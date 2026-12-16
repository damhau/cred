package main

type rect struct{ left, top, right, bottom int32 }

// placeNextTo returns where a window of this size goes to sit just above the prompt, or just below it when the screen has
// no room above.
func placeNextTo(prompt, screen rect, width, height, gap int32) (x, y int32) {
	x = prompt.left + (prompt.right-prompt.left-width)/2
	x = max(screen.left, min(x, screen.right-width))
	y = prompt.top - gap - height
	if below := prompt.bottom + gap; y < screen.top && below+height <= screen.bottom {
		y = below
	}
	return x, max(screen.top, y)
}
