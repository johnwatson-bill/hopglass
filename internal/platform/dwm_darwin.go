//go:build darwin && cgo

package platform

/*
#cgo CFLAGS: -x objective-c -fobjc-arc
#cgo LDFLAGS: -framework Cocoa
#import <Cocoa/Cocoa.h>

static void hopglassSetAppearance(int dark) {
	dispatch_async(dispatch_get_main_queue(), ^{
		if (NSApp == nil) {
			return;
		}
		NSAppearanceName name = dark ? NSAppearanceNameDarkAqua : NSAppearanceNameAqua;
		NSAppearance *appearance = [NSAppearance appearanceNamed:name];
		if (appearance != nil) {
			[NSApp setAppearance:appearance];
			for (NSWindow *win in [NSApp windows]) {
				[win setAppearance:appearance];
			}
		}
	});
}
*/
import "C"

// ApplyLiquidGlass applies native macOS Dark/Light Aqua window appearance asynchronously on the main thread.
func ApplyLiquidGlass(_ uintptr, darkMode bool) {
	if darkMode {
		C.hopglassSetAppearance(1)
	} else {
		C.hopglassSetAppearance(0)
	}
}

// ApplyEmbeddedWindowIcon is a no-op on macOS because the bundle icon comes from AppIcon.icns.
func ApplyEmbeddedWindowIcon(_ uintptr) {}
