//go:build windows

package main

import (
	"runtime"
	"slices"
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
	wmTimer          = 0x0113

	swpNoSize     = 0x0001
	swpNoZOrder   = 0x0004
	swpNoActivate = 0x0010
	swpShowWindow = 0x0040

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
	promptGap     = 8

	maxLines = 4

	openTimeout = 2 * time.Second

	// The class of the prompt's window. Its title would not do: Windows translates it.
	promptClass    = "Credential Dialog Xaml Host"
	followInterval = 50 * time.Millisecond
	promptWait     = 2 * time.Second
)

var (
	user32                = windows.NewLazySystemDLL("user32.dll")
	gdi32                 = windows.NewLazySystemDLL("gdi32.dll")
	procCreateWindowEx    = user32.NewProc("CreateWindowExW")
	procDestroyWindow     = user32.NewProc("DestroyWindow")
	procShowWindow        = user32.NewProc("ShowWindow")
	procSetWindowPos      = user32.NewProc("SetWindowPos")
	procGetWindowRect     = user32.NewProc("GetWindowRect")
	procFindWindowEx      = user32.NewProc("FindWindowExW")
	procSetTimer          = user32.NewProc("SetTimer")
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
		runtime.LockOSThread() // never unlocked: the thread ends with the goroutine, and its timer and DPI setting with it
		if procSetThreadDPI.Find() == nil {
			procSetThreadDPI.Call(dpiSystemAware)
		}
		hwnd, fonts := createWindow(w)
		f := follower{hwnd: hwnd, others: openPrompts(), since: time.Now()}
		opened <- openedWindow{hwnd, windows.GetCurrentThreadId()}
		if hwnd == 0 {
			return
		}
		if timer, _, _ := procSetTimer.Call(0, 0, uintptr(followInterval.Milliseconds()), 0); timer == 0 {
			f.show()
		}
		var m message
		for {
			if r, _, _ := procGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
				break
			}
			if m.hwnd == 0 && m.id == wmTimer {
				f.follow()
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

// follower keeps our window next to the prompt, which Windows opens after it, resizes between its steps, and lets you drag.
type follower struct {
	hwnd   windows.HWND
	others []windows.HWND // prompts that were already open: they belong to another program
	since  time.Time
	shown  bool
}

func (f *follower) follow() {
	for _, prompt := range openPrompts() {
		if slices.Contains(f.others, prompt) {
			continue
		}
		at, own := windowRect(prompt), windowRect(f.hwnd)
		x, y := placeNextTo(at, workArea(prompt), own.right-own.left, own.bottom-own.top, scale(promptGap))
		if !f.shown || x != own.left || y != own.top {
			procSetWindowPos.Call(uintptr(f.hwnd), 0, uintptr(x), uintptr(y), 0, 0, swpNoSize|swpNoZOrder|swpNoActivate|swpShowWindow)
			f.shown = true
		}
		return
	}
	if !f.shown && time.Since(f.since) > promptWait {
		f.show()
	}
}

// show leaves the window where it was created, for a Windows whose prompt cannot be found.
func (f *follower) show() {
	procShowWindow.Call(uintptr(f.hwnd), swShowNoActivate)
	f.shown = true
}

func openPrompts() (prompts []windows.HWND) {
	class := wide(promptClass)
	for h := uintptr(0); ; {
		if h, _, _ = procFindWindowEx.Call(0, h, uintptr(unsafe.Pointer(class)), 0); h == 0 {
			return prompts
		}
		if r := windowRect(windows.HWND(h)); windows.IsWindowVisible(windows.HWND(h)) && !cloaked(windows.HWND(h)) && r.right > r.left && r.bottom > r.top {
			prompts = append(prompts, windows.HWND(h))
		}
	}
}

// cloaked windows count as visible although they are not drawn.
func cloaked(hwnd windows.HWND) bool {
	var v uint32
	err := windows.DwmGetWindowAttribute(hwnd, windows.DWMWA_CLOAKED, unsafe.Pointer(&v), uint32(unsafe.Sizeof(v)))
	return err == nil && v != 0
}

func windowRect(hwnd windows.HWND) (r rect) {
	procGetWindowRect.Call(uintptr(hwnd), uintptr(unsafe.Pointer(&r)))
	return r
}

func scale(px int32) int32 {
	dpi := uintptr(96)
	if procGetDPIForSystem.Find() == nil {
		dpi, _, _ = procGetDPIForSystem.Call()
	}
	return px * int32(dpi) / 96
}

// createWindow builds the window from STATIC controls only, so it needs no window procedure of its own. It starts hidden.
func createWindow(w promptWindow) (hwnd windows.HWND, fonts []uintptr) {
	lines := w.Lines[:min(len(w.Lines), maxLines)]
	width, height := scale(windowWidth), scale(2*windowPadding+titleHeight+lineHeight*int32(len(lines)))
	area := workArea(windows.GetForegroundWindow())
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

// workArea is the screen that shows a window, without the taskbar.
func workArea(hwnd windows.HWND) rect {
	info := monitorInfo{}
	info.size = uint32(unsafe.Sizeof(info))
	monitor, _, _ := procMonitorFromWindow.Call(uintptr(hwnd), monitorDefaultToPrimary)
	if ok, _, _ := procGetMonitorInfo.Call(monitor, uintptr(unsafe.Pointer(&info))); ok == 0 {
		return rect{0, 0, 1024, 768}
	}
	return info.work
}
