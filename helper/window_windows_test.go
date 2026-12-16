//go:build windows

package main

import (
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetWindow     = user32.NewProc("GetWindow")
	procGetWindowText = user32.NewProc("GetWindowTextW")
	procGetWindowRect = user32.NewProc("GetWindowRect")
)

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
	if !windows.IsWindowVisible(w.hwnd) {
		t.Error("the window is not visible")
	}
	if now := windows.GetForegroundWindow(); now == w.hwnd || now != before {
		t.Errorf("the foreground window changed from %x to %x (ours is %x)", before, now, w.hwnd)
	}
	want := "cred: read \"root\"|" + strings.Join(lines[:maxLines], "|")
	if got := strings.Join(childTexts(w.hwnd), "|"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	var r rect
	procGetWindowRect.Call(uintptr(w.hwnd), uintptr(unsafe.Pointer(&r)))
	if area := workArea(); r.left < area.left || r.top < area.top || r.right > area.right || r.bottom > area.bottom {
		t.Errorf("window %+v is outside the screen %+v", r, area)
	}

	w.close()
	for deadline := time.Now().Add(5 * time.Second); windows.IsWindow(w.hwnd); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the window stays open after close")
		}
	}
}
