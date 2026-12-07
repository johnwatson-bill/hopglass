#ifndef HOPGLASS_WIFI_DARWIN_H
#define HOPGLASS_WIFI_DARWIN_H

#include <stdint.h>

typedef struct {
    char *ssid;
    char *bssid;
    int rssi;
    int channel;
    int band;       // 1 = 2.4 GHz, 2 = 5 GHz, 3 = 6 GHz
    int width_mhz;  // 20, 40, 80, 160
    int phy_mode;   // CWPHYMode
    int security;   // CWSecurity
    uint8_t *ie_data;
    int ie_len;
} HopGlassWifiAP;

typedef struct {
    int available;
    int connected;
    char *iface_name;
    char *cur_ssid;
    char *cur_bssid;
    int cur_rssi;
    int cur_channel;
    int cur_band;
    int cur_width_mhz;
    int cur_phy_mode;
    int cur_security;
    double tx_rate_mbps;
    char *error_msg;
    HopGlassWifiAP *aps;
    int ap_count;
} HopGlassWifiScanResult;

void hopglass_wifi_request_location_auth(void);
HopGlassWifiScanResult *hopglass_wifi_scan(int trigger_active);
void hopglass_wifi_free(HopGlassWifiScanResult *res);

#endif
