//go:build windows

package main

import (
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wsPopup        = 0x80000000
	wsClipChildren = 0x02000000
	wsChild        = 0x40000000
	wsVisible      = 0x10000000
	wsBorder       = 0x00800000
	ssNoPrefix     = 0x00000080
	ssEndEllipsis  = 0x00004000

	wsExTopmost    = 0x00000008
	wsExToolWindow = 0x00000080
	wsExNoActivate = 0x08000000

	swShowNoActivate = 4
	wmSetFont        = 0x0030
	wmQuit           = 0x0012

	monitorDefaultToPrimary = 1
	fontNormal              = 400
	fontSemibold            = 600
	defaultCharset          = 1
	clearTypeQuality        = 5

	// In pixels at 96 DPI.
	windowWidth   = 620
	windowPadding = 16
	titleHeight   = 28
	lineHeight    = 22
	topMargin     = 24

	maxLines = 4

	openTimeout = 2 * time.Second
)

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	gdi32                 = windows.NewLazySystemDLL("gdi32.dll")
	procCreateWindowEx    = user32.NewProc("CreateWindowExW")
	procDestroyWindow     = user32.NewProc("DestroyWindow")
	procShowWindow        = user32.NewProc("ShowWindow")
	procUpdateWindow      = user32.NewProc("UpdateWindow")
	procSendMessage       = user32.NewProc("SendMessageW")
	procGetMessage        = user32.NewProc("GetMessageW")
	procDispatchMessage   = user32.NewProc("DispatchMessageW")
	procPostThreadMessage = user32.NewProc("PostThreadMessageW")
	procMonitorFromWindow = user32.NewProc("MonitorFromWindow")
	procGetMonitorInfo    = user32.NewProc("GetMonitorInfoW")
	procSetThreadDPI      = user32.NewProc("SetThreadDpiAwarenessContext")
	procGetDPIForSystem   = user32.NewProc("GetDpiForSystem")
	procCreateFont        = gdi32.NewProc("CreateFontW")
	procDeleteObject      = gdi32.NewProc("DeleteObject")

	dpiSystemAware = ^uintptr(1) // DPI_AWARENESS_CONTEXT_SYSTEM_AWARE, (HANDLE)-2
)

type rect struct{ left, top, right, bottom int32 }

type monitorInfo struct {
	size          uint32
	monitor, work rect
	flags         uint32
}

type message struct {
	hwnd           windows.HWND
	id             uint32
	wParam, lParam uintptr
	time           uint32
	x, y           int32
	private        uint32
}

type openedWindow struct {
	hwnd   windows.HWND
	thread uint32
}

func (windowsWebAuthn) show(w promptWindow) (hide func()) {
	return openWindow(w).close
}

// openWindow runs the window on a thread of its own, which has to keep answering its messages while the prompt blocks the
// caller. It never takes the focus: a PIN being typed has to reach the Windows prompt.
func openWindow(w promptWindow) openedWindow {
	opened := make(chan openedWindow, 1)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine, and its DPI setting with it
		hwnd, fonts := createWindow(w)
		opened <- openedWindow{hwnd, windows.GetCurrentThreadId()}
		if hwnd == 0 {
			return
		}
		var m message
		for {
			if r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
				break
			}
			procDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
		procDestroyWindow.Call(uintptr(hwnd))
		for _, f := range fonts {
			procDeleteObject.Call(f)
		}
	}()
	select {
	case o := <-opened:
		return o
	case <-time.After(openTimeout):
		return openedWindow{}
	}
}

// close does not wait: the answer to the prompt must not depend on the window, and it ends with the process anyway.
func (o openedWindow) close() {
	if o.hwnd != 0 {
		procPostThreadMessage.Call(uintptr(o.thread), wmQuit, 0, 0)
	}
}

// createWindow builds the window from STATIC controls only, so it needs no window procedure of its own.
func createWindow(w promptWindow) (hwnd windows.HWND, fonts []uintptr) {
	dpi := uintptr(96)
	if procSetThreadDPI.Find() == nil && procGetDPIForSystem.Find() == nil {
		procSetThreadDPI.Call(dpiSystemAware)
		dpi, _, _ = procGetDPIForSystem.Call()
	}
	scale := func(px int32) int32 { return px * int32(dpi) / 96 }

	lines := w.Lines[:min(len(w.Lines), maxLines)]
	width, height := scale(windowWidth), scale(2*windowPadding+titleHeight+lineHeight*int32(len(lines)))
	area := workArea()
	hwnd = createStatic(0, "", wsExTopmost|wsExToolWindow|wsExNoActivate, wsPopup|wsBorder|wsClipChildren,
		area.left+(area.right-area.left-width)/2, area.top+scale(topMargin), width, height)
	if hwnd == 0 {
		return 0, nil
	}
	bold, normal := createFont(scale(19), fontSemibold), createFont(scale(16), fontNormal)
	y := scale(windowPadding)
	row := func(text string, font uintptr, rowHeight int32) {
		child := createStatic(hwnd, text, 0, wsChild|wsVisible|ssNoPrefix|ssEndEllipsis, scale(windowPadding), y, width-2*scale(windowPadding), rowHeight)
		procSendMessage.Call(uintptr(child), wmSetFont, font, 0)
		y += rowHeight
	}
	row(w.Title, bold, scale(titleHeight))
	for _, line := range lines {
		row(line, normal, scale(lineHeight))
	}
	procShowWindow.Call(uintptr(hwnd), swShowNoActivate)
	procUpdateWindow.Call(uintptr(hwnd))
	return hwnd, []uintptr{bold, normal}
}

func createStatic(parent windows.HWND, text string, exStyle, style uintptr, x, y, width, height int32) windows.HWND {
	h, _, _ := procCreateWindowEx.Call(exStyle, uintptr(unsafe.Pointer(wide("STATIC"))), uintptr(unsafe.Pointer(wide(text))), style,
		uintptr(x), uintptr(y), uintptr(width), uintptr(height), uintptr(parent), 0, 0, 0)
	return windows.HWND(h)
}

func createFont(height int32, weight uintptr) uintptr {
	f, _, _ := procCreateFont.Call(uintptr(-height), 0, 0, 0, weight, 0, 0, 0, defaultCharset, 0, 0, clearTypeQuality, 0,
		uintptr(unsafe.Pointer(wide("Segoe UI"))))
	return f
}

// workArea is the screen of the window in use, without the taskbar: where Windows opens its prompt.
func workArea() rect {
	info := monitorInfo{}
	info.size = uint32(unsafe.Sizeof(info))
	monitor, _, _ := procMonitorFromWindow.Call(uintptr(windows.GetForegroundWindow()), monitorDefaultToPrimary)
	if ok, _, _ := procGetMonitorInfo.Call(monitor, uintptr(unsafe.Pointer(&info))); ok == 0 {
		return rect{0, 0, 1024, 768}
	}
	return info.work
}
