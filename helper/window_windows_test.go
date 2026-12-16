//go:build windows

package main

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetWindow     = user32.NewProc("GetWindow")
	procGetWindowText = user32.NewProc("GetWindowTextW")
	procRegisterClass = user32.NewProc("RegisterClassExW")
	procDefWindowProc = user32.NewProc("DefWindowProcW")
)

type windowClass struct {
	size, style                        uint32
	wndProc                            uintptr
	classExtra, windowExtra            int32
	instance, icon, cursor, background uintptr
	menuName, className                *uint16
	smallIcon                          uintptr
}

var registerPromptClass = sync.OnceFunc(func() {
	c := windowClass{wndProc: procDefWindowProc.Addr(), className: wide(promptClass)}
	c.size = uint32(unsafe.Sizeof(c))
	procRegisterClass.Call(uintptr(unsafe.Pointer(&c)))
})

// openFakePrompt opens a window that looks like the Windows prompt to the helper. The caller has to lock its thread.
func openFakePrompt(t *testing.T, at rect) windows.HWND {
	t.Helper()
	registerPromptClass()
	h, _, err := procCreateWindowEx.Call(wsExNoActivate, uintptr(unsafe.Pointer(wide(promptClass))), uintptr(unsafe.Pointer(wide("Windows Security"))),
		wsPopup|wsVisible, uintptr(at.left), uintptr(at.top), uintptr(at.right-at.left), uintptr(at.bottom-at.top), 0, 0, 0, 0)
	if h == 0 {
		t.Fatal("no fake prompt: ", err)
	}
	t.Cleanup(func() { procDestroyWindow.Call(h) })
	return windows.HWND(h)
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out: ", what)
		}
	}
}

func childTexts(parent windows.HWND) []string {
	const gwChild, gwHWNDNext = 5, 2
	var texts []string
	for h, _, _ := procGetWindow.Call(uintptr(parent), gwChild); h != 0; h, _, _ = procGetWindow.Call(h, gwHWNDNext) {
		buf := make([]uint16, 256)
		procGetWindowText.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		texts = append(texts, windows.UTF16ToString(buf))
	}
	return texts
}

func TestWindowShowsTheTextWithoutTakingTheFocus(t *testing.T) {
	before := windows.GetForegroundWindow()
	lines := []string{"asked by: cred get é & co", "started by: -bash", "3", "4", "one line too many"}
	w := openWindow(promptWindow{Title: "cred: read \"root\"", Lines: lines})
	if w.hwnd == 0 {
		t.Fatal("no window")
	}
	waitFor(t, "the window shows without a prompt to follow", func() bool { return windows.IsWindowVisible(w.hwnd) })
	if now := windows.GetForegroundWindow(); now == w.hwnd || now != before {
		t.Errorf("the foreground window changed from %x to %x (ours is %x)", before, now, w.hwnd)
	}
	want := "cred: read \"root\"|" + strings.Join(lines[:maxLines], "|")
	if got := strings.Join(childTexts(w.hwnd), "|"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	r, area := windowRect(w.hwnd), workArea(w.hwnd)
	if r.left < area.left || r.top < area.top || r.right > area.right || r.bottom > area.bottom {
		t.Errorf("window %+v is outside the screen %+v", r, area)
	}

	w.close()
	waitFor(t, "the window closes", func() bool { return !windows.IsWindow(w.hwnd) })
}

func TestWindowFollowsThePromptOpenedAfterIt(t *testing.T) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if procSetThreadDPI.Find() == nil {
		old, _, _ := procSetThreadDPI.Call(dpiSystemAware)
		defer procSetThreadDPI.Call(old)
	}
	openFakePrompt(t, rect{0, 400, 200, 500})
	w := openWindow(promptWindow{Title: "cred: read \"root\"", Lines: []string{"asked by: cred get root"}})
	if w.hwnd == 0 {
		t.Fatal("no window")
	}
	defer w.close()

	above := func(prompt windows.HWND) func() bool {
		return func() bool {
			own, at := windowRect(w.hwnd), windowRect(prompt)
			return windows.IsWindowVisible(w.hwnd) && own.bottom == at.top-scale(promptGap) && own.left <= at.left && own.right >= at.right
		}
	}
	prompt := openFakePrompt(t, rect{400, 300, 600, 400})
	waitFor(t, "the window is above the prompt, not above the one that was already open", above(prompt))

	procSetWindowPos.Call(uintptr(prompt), 0, 450, 350, 0, 0, swpNoSize|swpNoZOrder|swpNoActivate)
	waitFor(t, "the window follows the prompt", above(prompt))
}
