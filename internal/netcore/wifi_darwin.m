#import <Foundation/Foundation.h>
#import <CoreWLAN/CoreWLAN.h>
#import <CoreLocation/CoreLocation.h>
#include <stdlib.h>
#include <string.h>
#include "wifi_darwin.h"

@interface HopGlassLocationDelegate : NSObject <CLLocationManagerDelegate>
@end

@implementation HopGlassLocationDelegate

- (void)locationManagerDidChangeAuthorization:(CLLocationManager *)manager {
    if (manager.authorizationStatus != kCLAuthorizationStatusNotDetermined) {
        [manager stopUpdatingLocation];
    }
}

- (void)locationManager:(CLLocationManager *)manager didUpdateLocations:(NSArray<CLLocation *> *)locations {
    (void)locations;
    [manager stopUpdatingLocation];
}

- (void)locationManager:(CLLocationManager *)manager didFailWithError:(NSError *)error {
    (void)error;
    [manager stopUpdatingLocation];
}

@end

static HopGlassLocationDelegate *gLocDelegate = nil;
static CLLocationManager *gLocManager = nil;

// hopglass_wifi_request_location_auth triggers macOS CoreLocation authorization on the main runloop.
// Without a retained CLLocationManager call, macOS 14+ redacts CoreWLAN SSID/BSSID and never registers
// the app in System Settings -> Privacy & Security -> Location Services.
void hopglass_wifi_request_location_auth(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        @autoreleasepool {
            if (gLocDelegate == nil) {
                gLocDelegate = [[HopGlassLocationDelegate alloc] init];
            }
            if (gLocManager == nil) {
                gLocManager = [[CLLocationManager alloc] init];
                gLocManager.delegate = gLocDelegate;
                gLocManager.desiredAccuracy = kCLLocationAccuracyReduced;
            }
            if (gLocManager.authorizationStatus == kCLAuthorizationStatusNotDetermined) {
                [gLocManager requestWhenInUseAuthorization];
                [gLocManager startUpdatingLocation];
            }
        }
    });
}

static char *dupNSString(NSString *s) {
    if (s == nil) {
        return NULL;
    }
    const char *utf8 = [s UTF8String];
    if (utf8 == NULL) {
        return NULL;
    }
    return strdup(utf8);
}

static int mapBand(CWChannelBand b) {
    switch (b) {
        case kCWChannelBand2GHz: return 1;
        case kCWChannelBand5GHz: return 2;
        case 3:                  return 3; // kCWChannelBand6GHz (macOS 12+)
        default:                 return 0;
    }
}

static int mapWidthMHz(CWChannelWidth w) {
    switch (w) {
        case kCWChannelWidth20MHz:  return 20;
        case kCWChannelWidth40MHz:  return 40;
        case kCWChannelWidth80MHz:  return 80;
        case kCWChannelWidth160MHz: return 160;
        default:                    return 20;
    }
}

static int detectNetworkPHY(CWNetwork *net) {
    if ([net supportsPHYMode:kCWPHYMode11ax]) return 6;
    if ([net supportsPHYMode:kCWPHYMode11ac]) return 5;
    if ([net supportsPHYMode:kCWPHYMode11n])  return 4;
    if ([net supportsPHYMode:kCWPHYMode11g])  return 3;
    if ([net supportsPHYMode:kCWPHYMode11b])  return 2;
    if ([net supportsPHYMode:kCWPHYMode11a])  return 1;
    return 0;
}

static int detectNetworkSecurity(CWNetwork *net) {
    if ([net supportsSecurity:kCWSecurityWPA3Personal])       return 11;
    if ([net supportsSecurity:kCWSecurityWPA3Transition])     return 6;
    if ([net supportsSecurity:kCWSecurityWPA3Enterprise])     return 13;
    if ([net supportsSecurity:kCWSecurityWPA2Enterprise])     return 9;
    if ([net supportsSecurity:kCWSecurityWPA2Personal])       return 4;
    if ([net supportsSecurity:kCWSecurityWPAPersonalMixed])   return 4;
    if ([net supportsSecurity:kCWSecurityWPAPersonal])        return 2;
    if ([net supportsSecurity:kCWSecurityWEP])                return 1;
    if ([net supportsSecurity:kCWSecurityNone])               return 0;
    return 4;
}

HopGlassWifiScanResult *hopglass_wifi_scan(int trigger_active) {
    // Ensure macOS registers HopGlass in Location Services and prompts once for Wi-Fi SSID/BSSID access.
    hopglass_wifi_request_location_auth();

    @autoreleasepool {
        HopGlassWifiScanResult *res = (HopGlassWifiScanResult *)calloc(1, sizeof(HopGlassWifiScanResult));
        if (res == NULL) {
            return NULL;
        }

        CWWiFiClient *client = [CWWiFiClient sharedWiFiClient];
        CWInterface *iface = [client interface];
        if (iface == nil) {
            // Leave error_msg NULL so Go layer (wifi_darwin.go) populates a localized RU/EN message.
            return res;
        }

        res->available = 1;
        res->iface_name = dupNSString(iface.interfaceName);

        if (iface.powerOn && (iface.ssid != nil || iface.bssid != nil || iface.rssiValue != 0)) {
            res->connected = 1;
            res->cur_ssid = dupNSString(iface.ssid);
            res->cur_bssid = dupNSString(iface.bssid);
            res->cur_rssi = (int)iface.rssiValue;
            res->tx_rate_mbps = iface.transmitRate;
            res->cur_phy_mode = (int)iface.activePHYMode;
            res->cur_security = (int)iface.security;
            CWChannel *ch = iface.wlanChannel;
            if (ch != nil) {
                res->cur_channel = (int)ch.channelNumber;
                res->cur_band = mapBand(ch.channelBand);
                res->cur_width_mhz = mapWidthMHz(ch.channelWidth);
            }
        }

        NSSet<CWNetwork *> *networks = nil;
        NSError *scanErr = nil;
        if (!trigger_active) {
            networks = [iface cachedScanResults];
        }
        if (networks == nil || [networks count] == 0) {
            networks = [iface scanForNetworksWithName:nil error:&scanErr];
        }
        if (scanErr != nil && (networks == nil || [networks count] == 0)) {
            res->available = 0;
            res->error_msg = dupNSString([scanErr localizedDescription]);
            return res;
        }

        NSArray<CWNetwork *> *list = [networks allObjects];
        int count = (int)[list count];
        if (count > 0) {
            res->aps = (HopGlassWifiAP *)calloc((size_t)count, sizeof(HopGlassWifiAP));
            if (res->aps != NULL) {
                int outIdx = 0;
                for (CWNetwork *net in list) {
                    HopGlassWifiAP *ap = &res->aps[outIdx++];
                    ap->ssid = dupNSString(net.ssid);
                    ap->bssid = dupNSString(net.bssid);
                    ap->rssi = (int)net.rssiValue;
                    ap->phy_mode = detectNetworkPHY(net);
                    ap->security = detectNetworkSecurity(net);
                    CWChannel *ch = net.wlanChannel;
                    if (ch != nil) {
                        ap->channel = (int)ch.channelNumber;
                        ap->band = mapBand(ch.channelBand);
                        ap->width_mhz = mapWidthMHz(ch.channelWidth);
                    }
                    NSData *ie = net.informationElementData;
                    if (ie != nil && [ie length] > 0 && [ie length] <= 8192) {
                        ap->ie_len = (int)[ie length];
                        ap->ie_data = (uint8_t *)malloc((size_t)ap->ie_len);
                        if (ap->ie_data != NULL) {
                            memcpy(ap->ie_data, [ie bytes], (size_t)ap->ie_len);
                        } else {
                            ap->ie_len = 0;
                        }
                    }
                }
                res->ap_count = outIdx;
            }
        }
        return res;
    }
}

void hopglass_wifi_free(HopGlassWifiScanResult *res) {
    if (res == NULL) {
        return;
    }
    free(res->iface_name);
    free(res->cur_ssid);
    free(res->cur_bssid);
    free(res->error_msg);
    if (res->aps != NULL) {
        for (int i = 0; i < res->ap_count; i++) {
            free(res->aps[i].ssid);
            free(res->aps[i].bssid);
            free(res->aps[i].ie_data);
        }
        free(res->aps);
    }
    free(res);
}
