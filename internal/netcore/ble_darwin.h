#ifndef HOPGLASS_BLE_DARWIN_H
#define HOPGLASS_BLE_DARWIN_H

#include <stdint.h>

void *hopglass_ble_start(uint64_t scanner_id);
void hopglass_ble_stop(void *handle);

// Go callbacks exported from ble_darwin.go (non-const pointer types match cgo's _cgo_export.h)
extern void hopglassOnMacBLEState(uint64_t scanner_id, int state);
extern void hopglassOnMacBLEAdv(
    uint64_t scanner_id,
    uint64_t addr,
    int rssi,
    int has_tx,
    int tx_power,
    char *local_name,
    uint8_t *mfr_bytes,
    int mfr_len,
    uint16_t *svc16,
    int svc16_len
);

#endif
