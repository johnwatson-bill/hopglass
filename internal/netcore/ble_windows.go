//go:build windows

package netcore

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"hopglass/internal/i18n"
)

// JUSTIFIED-BY: Windows 10/11 exposes passive/active BLE advertisement scanning exclusively via
// WinRT BluetoothLEAdvertisementWatcher in combase.dll (no Win32 equivalent exists). Using raw
// COM vtable calls with process-heap-allocated handler objects keeps HopGlass CGO_ENABLED=0
// with zero extra go.mod dependencies. | UPGRADE: Switch to a pure Win32 API if Microsoft adds one.

var (
	modCombase                 = windows.NewLazySystemDLL("combase.dll")
	procRoInitialize           = modCombase.NewProc("RoInitialize")
	procRoUninitialize         = modCombase.NewProc("RoUninitialize")
	procRoActivateInstance     = modCombase.NewProc("RoActivateInstance")
	procWindowsCreateString    = modCombase.NewProc("WindowsCreateString")
	procWindowsDeleteString    = modCombase.NewProc("WindowsDeleteString")
	procWindowsGetStringRawBuf = modCombase.NewProc("WindowsGetStringRawBuffer")

	modKernel32BLE     = windows.NewLazySystemDLL("kernel32.dll")
	procGetProcessHeap = modKernel32BLE.NewProc("GetProcessHeap")
	procHeapAlloc      = modKernel32BLE.NewProc("HeapAlloc")
	procHeapFree       = modKernel32BLE.NewProc("HeapFree")

	modBthprops                 = windows.NewLazySystemDLL("bthprops.cpl")
	procBluetoothFindFirstRadio = modBthprops.NewProc("BluetoothFindFirstRadio")
	procBluetoothFindRadioClose = modBthprops.NewProc("BluetoothFindRadioClose")
)

const (
	roInitMultithreaded = 1
	heapZeroMemory      = 0x00000008
	hrOK                = 0
	hrFalse             = 1
	hrChangedMode       = 0x80010106
	hrNoInterface       = 0x80004002
	bleMaxSectionBytes  = 256
)

// WinRT / COM IIDs
var (
	iidIUnknown = windows.GUID{Data1: 0x00000000, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
	iidIAgile   = windows.GUID{Data1: 0x94EA2B94, Data2: 0xE9CC, Data3: 0x49E0, Data4: [8]byte{0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90}}

	// IBluetoothLEAdvertisementWatcher {A6AC336F-F3D3-4297-8D6C-C81EA6623F40}
	iidBLEWatcher = windows.GUID{Data1: 0xA6AC336F, Data2: 0xF3D3, Data3: 0x4297, Data4: [8]byte{0x8D, 0x6C, 0xC8, 0x1E, 0xA6, 0x62, 0x3F, 0x40}}
	// IBluetoothLEAdvertisementReceivedEventArgs2 {12D9C87B-0399-5F0E-A348-53B02B6B162E}
	iidBLEReceivedArgs2 = windows.GUID{Data1: 0x12D9C87B, Data2: 0x0399, Data3: 0x5F0E, Data4: [8]byte{0xA3, 0x48, 0x53, 0xB0, 0x2B, 0x6B, 0x16, 0x2E}}
	// ITypedEventHandler<BluetoothLEAdvertisementWatcher, BluetoothLEAdvertisementReceivedEventArgs>
	iidBLEReceivedHandler = windows.GUID{Data1: 0x90EB4ECA, Data2: 0xD465, Data3: 0x5EA0, Data4: [8]byte{0xA6, 0x1C, 0x03, 0x3C, 0x8C, 0x5E, 0xCE, 0xF2}}
	// ITypedEventHandler<BluetoothLEAdvertisementWatcher, BluetoothLEAdvertisementWatcherStoppedEventArgs>
	iidBLEStoppedHandler = windows.GUID{Data1: 0x9936A4DB, Data2: 0xDC99, Data3: 0x55C3, Data4: [8]byte{0x9E, 0x9B, 0xBF, 0x48, 0x54, 0xBD, 0x9E, 0xAB}}
	// IBufferByteAccess {905A0FEF-BC53-11DF-8C49-001E4FC686DA}
	iidIBufferByteAccess = windows.GUID{Data1: 0x905A0FEF, Data2: 0xBC53, Data3: 0x11DF, Data4: [8]byte{0x8C, 0x49, 0x00, 0x1E, 0x4F, 0xC6, 0x86, 0xDA}}
)

// Named WinRT COM vtable slot indices (0..2 = IUnknown, 3..5 = IInspectable).
const (
	vtUnknownQueryInterface = 0
	vtUnknownRelease        = 2

	vtWatcherPutScanningMode = 12
	vtWatcherStart           = 17
	vtWatcherStop            = 18
	vtWatcherAddReceived     = 19
	vtWatcherRemoveReceived  = 20
	vtWatcherAddStopped      = 21
	vtWatcherRemoveStopped   = 22

	vtRecvArgsGetRSSI          = 6
	vtRecvArgsGetAddress       = 7
	vtRecvArgsGetAdvertisement = 10
	vtRecvArgs2GetAddressType  = 6 // 0=Public, 1=Random, 2=Unspecified

	vtStopArgsGetError = 6

	vtAdvGetLocalName        = 8
	vtAdvGetServiceUuids     = 10
	vtAdvGetManufacturerData = 11
	vtAdvGetDataSections     = 12

	vtVecGetAt   = 6
	vtVecGetSize = 7

	vtManufGetCompanyID = 6
	vtManufGetData      = 8

	vtSectionGetDataType = 6
	vtSectionGetData     = 8

	vtBufferGetLength     = 7
	vtBufferByteAccessPtr = 3
)

type comObj struct {
	vtbl *[32]uintptr
}

func (o *comObj) call(idx int, args ...uintptr) uintptr {
	if o == nil || o.vtbl == nil {
		return 0x80004003 // E_POINTER
	}
	all := make([]uintptr, 0, 1+len(args))
	all = append(all, uintptr(unsafe.Pointer(o)))
	all = append(all, args...)
	r, _, _ := syscall.SyscallN(o.vtbl[idx], all...)
	return r
}

func (o *comObj) release() {
	if o != nil {
		o.call(vtUnknownRelease)
	}
}

func (o *comObj) queryInterface(iid *windows.GUID) (*comObj, uintptr) {
	var out *comObj
	hr := o.call(vtUnknownQueryInterface, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out)))
	return out, hr
}

func makeHString(s string) (uintptr, error) {
	u16, err := windows.UTF16FromString(s)
	if err != nil {
		return 0, err
	}
	if len(u16) == 0 {
		return 0, nil
	}
	var hs uintptr
	r, _, _ := procWindowsCreateString.Call(
		uintptr(unsafe.Pointer(&u16[0])),
		uintptr(len(u16)-1),
		uintptr(unsafe.Pointer(&hs)),
	)
	if uint32(r) != hrOK {
		return 0, fmt.Errorf("WindowsCreateString failed: 0x%08X", uint32(r))
	}
	return hs, nil
}

func deleteHString(hs uintptr) {
	if hs != 0 {
		_, _, _ = procWindowsDeleteString.Call(hs)
	}
}

func hstringToGo(hs uintptr) string {
	if hs == 0 {
		return ""
	}
	var length uint32
	ptr, _, _ := procWindowsGetStringRawBuf.Call(hs, uintptr(unsafe.Pointer(&length)))
	if ptr == 0 || length == 0 {
		return ""
	}
	// Copy UTF-16 code units safely via Windows UTF16PtrToString (HSTRING is always NUL-terminated).
	u16 := make([]uint16, 0, length)
	base := *(*unsafe.Pointer)(unsafe.Pointer(&ptr))
	raw := unsafe.Slice((*uint16)(base), int(length))
	u16 = append(u16, raw...)
	return windows.UTF16ToString(u16)
}

// --- Native process-heap COM event handler (zero Go pointers exposed to WinRT) ---

type bleHandlerVTable struct {
	queryInterface uintptr
	addRef         uintptr
	release        uintptr
	invoke         uintptr
}

type bleHandlerObj struct {
	vtbl   *bleHandlerVTable
	refCnt int32
	kind   int32 // 0 = Received, 1 = Stopped
	id     uint64
}

var (
	bleHandlerOnce sync.Once
	bleRecvVTable  *bleHandlerVTable
	bleStopVTable  *bleHandlerVTable

	bleScannerSeq atomic.Uint64
	bleScanners   sync.Map // uint64 -> *BLEScanner
)

func initBLEHandlerVTables() {
	bleHandlerOnce.Do(func() {
		heap, _, _ := procGetProcessHeap.Call()
		allocVT := func(invokeFn any) *bleHandlerVTable {
			p, _, _ := procHeapAlloc.Call(heap, heapZeroMemory, unsafe.Sizeof(bleHandlerVTable{}))
			vt := *(**bleHandlerVTable)(unsafe.Pointer(&p))
			vt.queryInterface = syscall.NewCallback(bleHandlerQueryInterface)
			vt.addRef = syscall.NewCallback(bleHandlerAddRef)
			vt.release = syscall.NewCallback(bleHandlerRelease)
			vt.invoke = syscall.NewCallback(invokeFn)
			return vt
		}
		bleRecvVTable = allocVT(bleHandlerInvokeReceived)
		bleStopVTable = allocVT(bleHandlerInvokeStopped)
	})
}

func allocBLEHandler(kind int32, scannerID uint64) *bleHandlerObj {
	initBLEHandlerVTables()
	heap, _, _ := procGetProcessHeap.Call()
	p, _, _ := procHeapAlloc.Call(heap, heapZeroMemory, unsafe.Sizeof(bleHandlerObj{}))
	if p == 0 {
		return nil
	}
	obj := *(**bleHandlerObj)(unsafe.Pointer(&p))
	if kind == 0 {
		obj.vtbl = bleRecvVTable
	} else {
		obj.vtbl = bleStopVTable
	}
	obj.refCnt = 1
	obj.kind = kind
	obj.id = scannerID
	return obj
}

func bleHandlerQueryInterface(this *bleHandlerObj, riid *windows.GUID, ppv **bleHandlerObj) uintptr {
	if this == nil || riid == nil || ppv == nil {
		return hrNoInterface
	}
	target := iidBLEReceivedHandler
	if this.kind == 1 {
		target = iidBLEStoppedHandler
	}
	if *riid == iidIUnknown || *riid == iidIAgile || *riid == target {
		*ppv = this
		atomic.AddInt32(&this.refCnt, 1)
		return hrOK
	}
	*ppv = nil
	return hrNoInterface
}

func bleHandlerAddRef(this *bleHandlerObj) uintptr {
	if this == nil {
		return 0
	}
	return uintptr(atomic.AddInt32(&this.refCnt, 1))
}

func bleHandlerRelease(this *bleHandlerObj) uintptr {
	if this == nil {
		return 0
	}
	n := atomic.AddInt32(&this.refCnt, -1)
	if n == 0 {
		heap, _, _ := procGetProcessHeap.Call()
		_, _, _ = procHeapFree.Call(heap, 0, uintptr(unsafe.Pointer(this)))
	}
	return uintptr(n)
}

func bleHandlerInvokeReceived(this *bleHandlerObj, _ *comObj, args *comObj) uintptr {
	if this == nil || args == nil {
		return hrOK
	}
	v, ok := bleScanners.Load(this.id)
	if !ok {
		return hrOK
	}
	sc := v.(*BLEScanner)

	var rssi int16
	var addr uint64
	if uint32(args.call(vtRecvArgsGetRSSI, uintptr(unsafe.Pointer(&rssi)))) != hrOK {
		return hrOK
	}
	if uint32(args.call(vtRecvArgsGetAddress, uintptr(unsafe.Pointer(&addr)))) != hrOK {
		return hrOK
	}

	raw := RawBLEAdv{
		Address:    addr,
		RSSI:       int(rssi),
		ReceivedAt: time.Now(),
	}

	// Query Win10 2004+ IBluetoothLEAdvertisementReceivedEventArgs2 for exact hardware Public/Random address type.
	if args2, hr2 := args.queryInterface(&iidBLEReceivedArgs2); uint32(hr2) == hrOK && args2 != nil {
		var addrType int32
		if uint32(args2.call(vtRecvArgs2GetAddressType, uintptr(unsafe.Pointer(&addrType)))) == hrOK {
			if addrType == 0 || addrType == 1 {
				raw.HasAddressType = true
				raw.AddressIsRandom = addrType == 1
			}
		}
		args2.release()
	}

	var adv *comObj
	if uint32(args.call(vtRecvArgsGetAdvertisement, uintptr(unsafe.Pointer(&adv)))) == hrOK && adv != nil {
		defer adv.release()

		// 1. LocalName
		var nameHS uintptr
		if uint32(adv.call(vtAdvGetLocalName, uintptr(unsafe.Pointer(&nameHS)))) == hrOK && nameHS != 0 {
			raw.LocalName = hstringToGo(nameHS)
			deleteHString(nameHS)
		}

		// 2. ServiceUuids IVector<GUID>
		var svcVec *comObj
		if uint32(adv.call(vtAdvGetServiceUuids, uintptr(unsafe.Pointer(&svcVec)))) == hrOK && svcVec != nil {
			forEachWinRTVector(svcVec, 32, func(i uint32) {
				var g windows.GUID
				if uint32(svcVec.call(vtVecGetAt, uintptr(i), uintptr(unsafe.Pointer(&g)))) == hrOK {
					raw.ServiceUUIDs = append(raw.ServiceUUIDs, g.String())
				}
			})
			svcVec.release()
		}

		// 3. ManufacturerData IVector<IBluetoothLEManufacturerData>
		var mfVec *comObj
		if uint32(adv.call(vtAdvGetManufacturerData, uintptr(unsafe.Pointer(&mfVec)))) == hrOK && mfVec != nil {
			forEachWinRTVector(mfVec, 16, func(i uint32) {
				var item *comObj
				if uint32(mfVec.call(vtVecGetAt, uintptr(i), uintptr(unsafe.Pointer(&item)))) == hrOK && item != nil {
					var cid uint16
					if uint32(item.call(vtManufGetCompanyID, uintptr(unsafe.Pointer(&cid)))) == hrOK {
						var buf *comObj
						var data []byte
						if uint32(item.call(vtManufGetData, uintptr(unsafe.Pointer(&buf)))) == hrOK && buf != nil {
							data = readIBufferBytes(buf)
							buf.release()
						}
						raw.ManufacturerData = append(raw.ManufacturerData, BLEManufacturerData{
							CompanyID: cid,
							Data:      data,
						})
					}
					item.release()
				}
			})
			mfVec.release()
		}

		// 4. DataSections IVector<IBluetoothLEAdvertisementDataSection>
		var dsVec *comObj
		if uint32(adv.call(vtAdvGetDataSections, uintptr(unsafe.Pointer(&dsVec)))) == hrOK && dsVec != nil {
			forEachWinRTVector(dsVec, 32, func(i uint32) {
				var item *comObj
				if uint32(dsVec.call(vtVecGetAt, uintptr(i), uintptr(unsafe.Pointer(&item)))) == hrOK && item != nil {
					var dt byte
					if uint32(item.call(vtSectionGetDataType, uintptr(unsafe.Pointer(&dt)))) == hrOK && (dt == 0x0A || dt == 0x16) {
						var buf *comObj
						if uint32(item.call(vtSectionGetData, uintptr(unsafe.Pointer(&buf)))) == hrOK && buf != nil {
							data := readIBufferBytes(buf)
							buf.release()
							raw.DataSections = append(raw.DataSections, BLEDataSection{
								DataType: dt,
								Data:     data,
							})
						}
					}
					item.release()
				}
			})
			dsVec.release()
		}
	}

	sc.store.ingest(raw)
	sc.notifyUpdate()
	return hrOK
}

func forEachWinRTVector(vec *comObj, maxItems uint32, fn func(i uint32)) {
	var cnt uint32
	if uint32(vec.call(vtVecGetSize, uintptr(unsafe.Pointer(&cnt)))) != hrOK {
		return
	}
	if cnt > maxItems {
		cnt = maxItems
	}
	for i := uint32(0); i < cnt; i++ {
		fn(i)
	}
}

func bleHandlerInvokeStopped(this *bleHandlerObj, _ *comObj, args *comObj) uintptr {
	if this == nil {
		return hrOK
	}
	v, ok := bleScanners.Load(this.id)
	if !ok {
		return hrOK
	}
	sc := v.(*BLEScanner)
	var errCode int32
	if args != nil {
		_ = args.call(vtStopArgsGetError, uintptr(unsafe.Pointer(&errCode)))
	}
	sc.handleWatcherStopped(this.id, errCode)
	return hrOK
}

func readIBufferBytes(buf *comObj) []byte {
	if buf == nil {
		return nil
	}
	var length uint32
	if uint32(buf.call(vtBufferGetLength, uintptr(unsafe.Pointer(&length)))) != hrOK || length == 0 {
		return nil
	}
	if length > bleMaxSectionBytes {
		length = bleMaxSectionBytes
	}
	access, hr := buf.queryInterface(&iidIBufferByteAccess)
	if uint32(hr) != hrOK || access == nil {
		return nil
	}
	defer access.release()

	var rawPtr *byte
	if uint32(access.call(vtBufferByteAccessPtr, uintptr(unsafe.Pointer(&rawPtr)))) != hrOK || rawPtr == nil {
		return nil
	}
	src := unsafe.Slice(rawPtr, int(length))
	out := make([]byte, int(length))
	copy(out, src)
	return out
}

type bluetoothFindRadioParams struct {
	Size uint32
}

// hasBluetoothRadio performs a fast Win32 check for at least one enabled Bluetooth radio.
func hasBluetoothRadio() bool {
	if procBluetoothFindFirstRadio.Find() != nil {
		return false
	}
	params := bluetoothFindRadioParams{Size: uint32(unsafe.Sizeof(bluetoothFindRadioParams{}))}
	var radio windows.Handle
	findHandle, _, _ := procBluetoothFindFirstRadio.Call(
		uintptr(unsafe.Pointer(&params)),
		uintptr(unsafe.Pointer(&radio)),
	)
	if findHandle == 0 {
		return false
	}
	if radio != 0 {
		_ = windows.CloseHandle(radio)
	}
	_, _, _ = procBluetoothFindRadioClose.Call(findHandle)
	return true
}

// BLEScanner runs a background Windows 10/11 WinRT BluetoothLEAdvertisementWatcher and maintains
// a live merged table of nearby BLE gadgets with automatic expiry.
type BLEScanner struct {
	mu         sync.Mutex
	id         uint64
	running    bool
	available  bool
	statusText string
	errText    string
	stopCh     chan struct{}
	doneCh     chan struct{}
	onUpdate   func()
	lastNotify time.Time
	store      *bleDeviceStore
}

// NewBLEScanner creates a new idle Bluetooth LE scanner.
func NewBLEScanner(onUpdate func()) *BLEScanner {
	return &BLEScanner{
		onUpdate:   onUpdate,
		store:      newBLEDeviceStore(),
		statusText: i18n.T("Остановлен", "Stopped"),
	}
}

func (s *BLEScanner) notifyUpdate() {
	s.mu.Lock()
	cb := s.onUpdate
	now := time.Now()
	if cb == nil || now.Sub(s.lastNotify) < 600*time.Millisecond {
		s.mu.Unlock()
		return
	}
	s.lastNotify = now
	s.mu.Unlock()
	cb()
}

func (s *BLEScanner) handleWatcherStopped(id uint64, errCode int32) {
	s.mu.Lock()
	if s.id != id {
		s.mu.Unlock()
		return
	}
	wasRunning := s.running
	stopCh := s.stopCh
	s.stopCh = nil
	s.running = false
	if errCode != 0 {
		// BluetoothError: 1=RadioNotAvailable, 3=DisabledByPolicy, 4=NotSupported, 5=DisabledByUser
		switch errCode {
		case 1, 5:
			s.available = false
			s.errText = i18n.T("Bluetooth выключен или адаптер недоступен. Включите Bluetooth в параметрах Windows.", "Bluetooth is off or adapter unavailable. Enable Bluetooth in Windows Settings.")
			s.statusText = i18n.T("Bluetooth выключен", "Bluetooth off")
		case 3:
			s.available = false
			s.errText = i18n.T("Сканирование Bluetooth запрещено политикой Windows.", "Bluetooth scanning is disabled by Windows policy.")
			s.statusText = i18n.T("Запрещено политикой", "Blocked by policy")
		case 4:
			s.available = false
			s.errText = i18n.T("Адаптер не поддерживает Bluetooth Low Energy (BLE).", "Adapter does not support Bluetooth Low Energy (BLE).")
			s.statusText = i18n.T("BLE не поддерживается", "BLE not supported")
		default:
			s.errText = i18n.Tf("Сканер Bluetooth остановлен системой (код %d).", "Bluetooth scanner stopped by OS (code %d).", errCode)
			s.statusText = i18n.T("Ошибка BLE", "BLE error")
		}
	} else if s.errText == "" {
		s.statusText = i18n.T("Остановлен", "Stopped")
	}
	cb := s.onUpdate
	s.mu.Unlock()

	bleScanners.Delete(id)
	if stopCh != nil {
		close(stopCh)
	}
	if wasRunning && cb != nil {
		cb()
	}
}

// Start launches the WinRT BLE advertisement watcher in a dedicated COM MTA goroutine.
// Calling Start when already running is a safe no-op.
func (s *BLEScanner) Start() error {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	if procRoActivateInstance.Find() != nil {
		s.available = false
		s.errText = i18n.T("WinRT (combase.dll) недоступен на этой версии Windows.", "WinRT (combase.dll) is unavailable on this Windows version.")
		s.statusText = i18n.T("Не поддерживается", "Not supported")
		s.mu.Unlock()
		return fmt.Errorf("%s", s.errText)
	}
	if !hasBluetoothRadio() {
		s.available = false
		s.errText = i18n.T("Активный Bluetooth-адаптер не обнаружен (или выключен в Windows).", "No active Bluetooth adapter found (or disabled in Windows).")
		s.statusText = i18n.T("Bluetooth выключен", "Bluetooth off")
		s.mu.Unlock()
		return fmt.Errorf("%s", s.errText)
	}

	id := bleScannerSeq.Add(1)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	s.id = id
	s.stopCh = stopCh
	s.doneCh = doneCh
	s.running = true
	s.available = true
	s.errText = ""
	s.statusText = i18n.T("Запуск BLE...", "Starting BLE...")
	s.mu.Unlock()

	bleScanners.Store(id, s)

	readyCh := make(chan error, 1)
	go s.runWatcher(id, stopCh, doneCh, readyCh)

	err := <-readyCh
	if err != nil {
		s.mu.Lock()
		if s.id == id {
			s.running = false
			s.available = false
			s.stopCh = nil
			s.doneCh = nil
			s.errText = err.Error()
			s.statusText = i18n.T("Ошибка BLE", "BLE error")
		}
		s.mu.Unlock()
		bleScanners.Delete(id)
		return err
	}
	return nil
}

func (s *BLEScanner) runWatcher(id uint64, stopCh <-chan struct{}, doneCh chan struct{}, readyCh chan<- error) {
	defer close(doneCh)
	defer bleScanners.Delete(id)

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hrInit, _, _ := procRoInitialize.Call(roInitMultithreaded)
	if uint32(hrInit) == hrOK || uint32(hrInit) == hrFalse {
		defer procRoUninitialize.Call()
	} else if uint32(hrInit) != hrChangedMode {
		readyCh <- fmt.Errorf(i18n.T("не удалось инициализировать WinRT (0x%08X)", "failed to initialize WinRT (0x%08X)"), uint32(hrInit))
		return
	}

	classHS, err := makeHString("Windows.Devices.Bluetooth.Advertisement.BluetoothLEAdvertisementWatcher")
	if err != nil {
		readyCh <- err
		return
	}
	defer deleteHString(classHS)

	var insp *comObj
	hrAct, _, _ := procRoActivateInstance.Call(classHS, uintptr(unsafe.Pointer(&insp)))
	if uint32(hrAct) != hrOK || insp == nil {
		readyCh <- fmt.Errorf(i18n.T("BluetoothLEAdvertisementWatcher недоступен (0x%08X)", "BluetoothLEAdvertisementWatcher unavailable (0x%08X)"), uint32(hrAct))
		return
	}
	defer insp.release()

	watcher, hrQI := insp.queryInterface(&iidBLEWatcher)
	if uint32(hrQI) != hrOK || watcher == nil {
		readyCh <- fmt.Errorf(i18n.T("интерфейс BLE-сканера недоступен (0x%08X)", "BLE scanner interface unavailable (0x%08X)"), uint32(hrQI))
		return
	}
	defer watcher.release()

	// Active mode (1) requests ScanResponse packets so devices reveal their LocalName.
	_ = watcher.call(vtWatcherPutScanningMode, 1)

	recvHandler := allocBLEHandler(0, id)
	stopHandler := allocBLEHandler(1, id)
	if recvHandler == nil || stopHandler == nil {
		if recvHandler != nil {
			bleHandlerRelease(recvHandler)
		}
		if stopHandler != nil {
			bleHandlerRelease(stopHandler)
		}
		readyCh <- fmt.Errorf("%s", i18n.T("не удалось выделить обработчик событий BLE", "failed to allocate BLE event handler"))
		return
	}
	defer bleHandlerRelease(recvHandler)
	defer bleHandlerRelease(stopHandler)

	var recvToken int64
	if hr := uint32(watcher.call(vtWatcherAddReceived, uintptr(unsafe.Pointer(recvHandler)), uintptr(unsafe.Pointer(&recvToken)))); hr != hrOK {
		readyCh <- fmt.Errorf(i18n.T("не удалось подписаться на BLE-пакеты (0x%08X)", "failed to subscribe to BLE packets (0x%08X)"), hr)
		return
	}
	defer watcher.call(vtWatcherRemoveReceived, uintptr(recvToken))

	var stopToken int64
	if hr := uint32(watcher.call(vtWatcherAddStopped, uintptr(unsafe.Pointer(stopHandler)), uintptr(unsafe.Pointer(&stopToken)))); hr == hrOK {
		defer watcher.call(vtWatcherRemoveStopped, uintptr(stopToken))
	}

	if hr := uint32(watcher.call(vtWatcherStart)); hr != hrOK {
		readyCh <- fmt.Errorf(i18n.T("не удалось запустить BLE-сканирование (0x%08X) — проверьте, что Bluetooth включён", "failed to start BLE scan (0x%08X) — verify Bluetooth is enabled"), hr)
		return
	}
	defer watcher.call(vtWatcherStop)

	s.mu.Lock()
	if s.id == id && s.running {
		s.statusText = i18n.T("BLE активен (2.4 ГГц)", "BLE active (2.4 GHz)")
	}
	s.mu.Unlock()
	readyCh <- nil

	<-stopCh
}

// Stop stops the BLE watcher safely and waits for its COM goroutine to clean up.
// Idempotent: safe to call multiple times or when never started.
func (s *BLEScanner) Stop() {
	s.mu.Lock()
	if !s.running && s.stopCh == nil {
		s.mu.Unlock()
		return
	}
	stopCh := s.stopCh
	doneCh := s.doneCh
	id := s.id
	s.stopCh = nil
	s.doneCh = nil
	s.running = false
	if s.errText == "" {
		s.statusText = i18n.T("Остановлен", "Stopped")
	}
	s.mu.Unlock()

	bleScanners.Delete(id)
	if stopCh != nil {
		close(stopCh)
	}
	if doneCh != nil {
		select {
		case <-doneCh:
		case <-time.After(2 * time.Second):
		}
	}
}

// Snapshot returns the current status and non-expired BLE devices sorted closest-first.
func (s *BLEScanner) Snapshot() BLEStatus {
	s.mu.Lock()
	st := BLEStatus{
		Available:  s.available,
		Running:    s.running,
		StatusText: s.statusText,
		Error:      s.errText,
	}
	s.mu.Unlock()
	st.Devices = s.store.snapshot(time.Now())
	return st
}

// ScanBLEOnce runs a bounded BLE advertisement scan for the given duration (or until ctx is cancelled).
func ScanBLEOnce(ctx context.Context, duration time.Duration) BLEStatus {
	if duration <= 0 {
		duration = 2 * time.Second
	}
	if duration > 15*time.Second {
		duration = 15 * time.Second
	}
	sc := NewBLEScanner(nil)
	if err := sc.Start(); err != nil {
		return sc.Snapshot()
	}
	defer sc.Stop()

	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
	sc.Stop()
	return sc.Snapshot()
}
