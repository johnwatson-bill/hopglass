#import <Foundation/Foundation.h>
#import <CoreBluetooth/CoreBluetooth.h>
#include <stdint.h>
#include <string.h>
#include "ble_darwin.h"

static uint64_t hashUUIDToAddr48(NSUUID *uuid) {
    if (uuid == nil) {
        return 0;
    }
    uuid_t bytes;
    [uuid getUUIDBytes:bytes];
    // FNV-1a 64-bit hash folded to 48-bit pseudo-address (locally administered bit set)
    uint64_t h = 14695981039346656037ULL;
    for (int i = 0; i < 16; i++) {
        h ^= (uint64_t)bytes[i];
        h *= 1099511628211ULL;
    }
    return (h & 0x0000FFFFFFFFFFFFULL) | 0x0000020000000000ULL;
}

@interface HopGlassBLEDelegate : NSObject <CBCentralManagerDelegate>
@property (nonatomic, assign) uint64_t scannerID;
@property (nonatomic, strong) CBCentralManager *central;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, assign) BOOL stopped;
@end

@implementation HopGlassBLEDelegate

- (instancetype)initWithScannerID:(uint64_t)sid {
    self = [super init];
    if (self != nil) {
        _scannerID = sid;
        _stopped = NO;
        _queue = dispatch_queue_create("info.pcheck.hopglass.ble", DISPATCH_QUEUE_SERIAL);
        NSDictionary *opts = @{ CBCentralManagerOptionShowPowerAlertKey: @NO };
        _central = [[CBCentralManager alloc] initWithDelegate:self queue:_queue options:opts];
    }
    return self;
}

- (void)stopScanning {
    dispatch_sync(self.queue, ^{
        self.stopped = YES;
        if (self.central != nil) {
            if (self.central.state == CBManagerStatePoweredOn) {
                [self.central stopScan];
            }
            self.central.delegate = nil;
            self.central = nil;
        }
    });
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
    if (self.stopped) {
        return;
    }
    int st = (int)central.state;
    hopglassOnMacBLEState(self.scannerID, st);
    if (central.state == CBManagerStatePoweredOn) {
        NSDictionary *scanOpts = @{ CBCentralManagerScanOptionAllowDuplicatesKey: @YES };
        [central scanForPeripheralsWithServices:nil options:scanOpts];
    }
}

- (void)centralManager:(CBCentralManager *)central
 didDiscoverPeripheral:(CBPeripheral *)peripheral
     advertisementData:(NSDictionary<NSString *, id> *)advertisementData
                  RSSI:(NSNumber *)RSSI {
    if (self.stopped) {
        return;
    }
    int rssiVal = [RSSI intValue];
    if (rssiVal == 127 || rssiVal == 0) {
        return; // Apple uses 127 to indicate RSSI unavailable
    }

    uint64_t addr = hashUUIDToAddr48(peripheral.identifier);

    NSString *name = advertisementData[CBAdvertisementDataLocalNameKey];
    if (name == nil || [name length] == 0) {
        name = peripheral.name;
    }
    const char *cName = (name != nil) ? [name UTF8String] : "";

    int hasTx = 0;
    int txPower = 0;
    NSNumber *txNum = advertisementData[CBAdvertisementDataTxPowerLevelKey];
    if (txNum != nil) {
        hasTx = 1;
        txPower = [txNum intValue];
    }

    const uint8_t *mfrPtr = NULL;
    int mfrLen = 0;
    NSData *mfrData = advertisementData[CBAdvertisementDataManufacturerDataKey];
    if (mfrData != nil && [mfrData length] >= 2 && [mfrData length] <= 256) {
        mfrPtr = (const uint8_t *)[mfrData bytes];
        mfrLen = (int)[mfrData length];
    }

    uint16_t svcBuf[16];
    int svcCount = 0;
    NSArray<CBUUID *> *svcs = advertisementData[CBAdvertisementDataServiceUUIDsKey];
    if (svcs != nil) {
        for (CBUUID *u in svcs) {
            if (svcCount >= 16) break;
            NSData *d = u.data;
            if ([d length] == 2) {
                const uint8_t *b = (const uint8_t *)[d bytes];
                svcBuf[svcCount++] = (uint16_t)((b[0] << 8) | b[1]);
            }
        }
    }

    hopglassOnMacBLEAdv(
        self.scannerID,
        addr,
        rssiVal,
        hasTx,
        txPower,
        (char *)cName,
        (uint8_t *)mfrPtr,
        mfrLen,
        svcBuf,
        svcCount
    );
}

@end

void *hopglass_ble_start(uint64_t scanner_id) {
    @autoreleasepool {
        HopGlassBLEDelegate *del = [[HopGlassBLEDelegate alloc] initWithScannerID:scanner_id];
        return (__bridge_retained void *)del;
    }
}

void hopglass_ble_stop(void *handle) {
    if (handle == NULL) {
        return;
    }
    @autoreleasepool {
        HopGlassBLEDelegate *del = (__bridge_transfer HopGlassBLEDelegate *)handle;
        [del stopScanning];
    }
}
