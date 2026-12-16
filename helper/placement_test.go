package main

import "testing"

func TestPlaceNextTo(t *testing.T) {
	screen := rect{0, 0, 1920, 1040}
	for name, c := range map[string]struct {
		prompt, screen rect
		x, y           int32
	}{
		"above and centred":          {rect{700, 300, 1150, 700}, screen, 615, 192},
		"below without room above":   {rect{700, 50, 1150, 450}, screen, 615, 458},
		"top without room at all":    {rect{700, 50, 1150, 1000}, screen, 615, 0},
		"kept inside the left edge":  {rect{0, 300, 450, 700}, screen, 0, 192},
		"kept inside the right edge": {rect{1470, 300, 1920, 700}, screen, 1300, 192},
		"screen left of the main":    {rect{-1200, 300, -750, 700}, rect{-1920, 0, 0, 1080}, -1285, 192},
	} {
		if x, y := placeNextTo(c.prompt, c.screen, 620, 100, 8); x != c.x || y != c.y {
			t.Errorf("%s: got %d,%d, want %d,%d", name, x, y, c.x, c.y)
		}
	}
}
