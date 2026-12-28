// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package qrscan

import (
	"fmt"
	"image"
	"image/draw"
	"strings"

	"github.com/kbinani/screenshot"
	"github.com/makiuchi-d/gozxing"
	multiqrcode "github.com/makiuchi-d/gozxing/multi/qrcode"
	"github.com/makiuchi-d/gozxing/qrcode"
)

// The three screenshot entry points are held behind package-level function
// variables rather than called directly, so ScanScreen's control flow (no
// displays, an out-of-range index, a capture failure) can be exercised by a
// unit test without depending on a real display or modifying the host.
// Production code never reassigns these; only tests do.
var (
	numActiveDisplays = screenshot.NumActiveDisplays
	getDisplayBounds  = screenshot.GetDisplayBounds
	captureRect       = screenshot.CaptureRect
)

// ScanMode controls which QR code URI schemes the scanner accepts.
type ScanMode int

const (
	// ScanModeOTP accepts only otpauth:// URIs (default, backward compatible).
	ScanModeOTP ScanMode = iota

	// ScanModePairing accepts only xkey-pair:// URIs.
	ScanModePairing

	// ScanModeAny accepts any QR code content without filtering.
	ScanModeAny
)

// URI scheme prefixes for each scan mode.
const (
	schemeOTPAuth = "otpauth://"
	schemePairing = "xkey-pair://"
)

// ScanResult contains the result of a QR code scan.
type ScanResult struct {
	// URI is the matched URI extracted from the QR code.
	URI string

	// DisplayIndex is the display where the QR code was found.
	DisplayIndex int

	// RawContent is the raw content of the QR code (before validation).
	RawContent string
}

// Scanner scans screens for QR codes.
type Scanner struct {
	// AllowMultiple returns every distinct QR code of each display. If false,
	// only the first code of a display is read, and ErrMultipleQRCodesFound is
	// returned when several displays show one.
	AllowMultiple bool

	// Mode controls which URI schemes are accepted. Defaults to ScanModeOTP.
	Mode ScanMode
}

// NewScanner creates a new QR code scanner with default OTP mode.
func NewScanner() *Scanner {
	return &Scanner{}
}

// NumDisplays returns the number of active displays.
func NumDisplays() int {
	return numActiveDisplays()
}

// ScanScreen captures the specified display and scans for QR codes.
// displayIndex is 0-based. Use -1 to scan all displays: a display that cannot
// be captured is skipped, and ErrScreenCaptureFailed is returned when none can.
func (s *Scanner) ScanScreen(displayIndex int) ([]*ScanResult, error) {
	n := numActiveDisplays()
	if n == 0 {
		return nil, ErrNoDisplaysFound
	}

	var results []*ScanResult

	if displayIndex >= 0 {
		// Scan specific display
		if displayIndex >= n {
			return nil, ErrDisplayIndexOutOfRange
		}
		found, err := s.scanDisplay(displayIndex)
		if err != nil {
			return nil, err
		}
		results = append(results, found...)
	} else {
		// Scan all displays
		var lastErr error
		failed := 0
		for i := 0; i < n; i++ {
			found, err := s.scanDisplay(i)
			if err != nil {
				// Continue scanning other displays on error
				lastErr = err
				failed++
				continue
			}
			results = append(results, found...)
		}
		// With no display captured, nothing was searched for a QR code.
		if failed == n {
			return nil, lastErr
		}
	}

	if len(results) == 0 {
		return nil, ErrNoQRCodeFound
	}

	filtered := s.filterResults(results)

	if len(filtered) == 0 {
		return nil, ErrInvalidQRContent
	}

	if len(filtered) > 1 && !s.AllowMultiple {
		return filtered, ErrMultipleQRCodesFound
	}

	return filtered, nil
}

// ScanAllScreens scans all displays and returns all found QR codes.
func (s *Scanner) ScanAllScreens() ([]*ScanResult, error) {
	return s.ScanScreen(-1)
}

// scanDisplay captures and scans a single display.
func (s *Scanner) scanDisplay(displayIndex int) ([]*ScanResult, error) {
	bounds := getDisplayBounds(displayIndex)
	img, err := captureRect(bounds)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrScreenCaptureFailed, err)
	}

	return s.scanImage(img, displayIndex)
}

// scanImage scans an image for QR codes using a multi-pass strategy: the full
// image, then overlapping subregions for better detection of small QR codes on
// large/HiDPI displays. It returns the first code found, or, with
// AllowMultiple, every distinct code in the order found, which is the same for
// the same image.
func (s *Scanner) scanImage(img image.Image, displayIndex int) ([]*ScanResult, error) {
	if s.AllowMultiple {
		return s.scanImageMultiple(img, displayIndex), nil
	}

	if result := s.decodeQR(img); result != nil {
		return []*ScanResult{{
			RawContent:   result.GetText(),
			DisplayIndex: displayIndex,
		}}, nil
	}

	for _, r := range subregions(img.Bounds()) {
		if result := s.decodeQR(cropImage(img, r)); result != nil {
			return []*ScanResult{{
				RawContent:   result.GetText(),
				DisplayIndex: displayIndex,
			}}, nil
		}
	}

	return nil, nil
}

// scanImageMultiple searches the full image and every subregion, whatever the
// earlier passes found, since a small code may be readable only in a
// subregion. The subregions overlap, so codes are told apart by content.
func (s *Scanner) scanImageMultiple(img image.Image, displayIndex int) []*ScanResult {
	var results []*ScanResult
	seen := make(map[string]struct{})
	collect := func(contents []string) {
		for _, content := range contents {
			if _, ok := seen[content]; ok {
				continue
			}
			seen[content] = struct{}{}
			results = append(results, &ScanResult{
				RawContent:   content,
				DisplayIndex: displayIndex,
			})
		}
	}

	collect(s.decodeAllQR(img))
	for _, r := range subregions(img.Bounds()) {
		collect(s.decodeAllQR(cropImage(img, r)))
	}
	return results
}

// subregions returns the overlapping parts of an image to search for small QR
// codes, or nil when the image is too small to need them. Each region is 60%
// of the total dimensions, giving 20% overlap between adjacent quadrants so QR
// codes near boundaries aren't split.
func subregions(bounds image.Rectangle) []image.Rectangle {
	w, h := bounds.Dx(), bounds.Dy()

	if w <= 400 || h <= 400 {
		return nil
	}

	subW, subH := w*6/10, h*6/10
	return []image.Rectangle{
		// Center crop (most likely location for browser-displayed QR codes)
		{
			Min: image.Point{X: bounds.Min.X + (w-subW)/2, Y: bounds.Min.Y + (h-subH)/2},
			Max: image.Point{X: bounds.Min.X + (w+subW)/2, Y: bounds.Min.Y + (h+subH)/2},
		},
		// Top-left quadrant
		{
			Min: bounds.Min,
			Max: image.Point{X: bounds.Min.X + subW, Y: bounds.Min.Y + subH},
		},
		// Top-right quadrant
		{
			Min: image.Point{X: bounds.Max.X - subW, Y: bounds.Min.Y},
			Max: image.Point{X: bounds.Max.X, Y: bounds.Min.Y + subH},
		},
		// Bottom-left quadrant
		{
			Min: image.Point{X: bounds.Min.X, Y: bounds.Max.Y - subH},
			Max: image.Point{X: bounds.Min.X + subW, Y: bounds.Max.Y},
		},
		// Bottom-right quadrant
		{
			Min: image.Point{X: bounds.Max.X - subW, Y: bounds.Max.Y - subH},
			Max: bounds.Max,
		},
	}
}

// decodeQR attempts to decode a QR code from the given image using
// the TRY_HARDER hint for improved detection of challenging QR codes.
func (s *Scanner) decodeQR(img image.Image) *gozxing.Result {
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return nil
	}

	return decodeBitmap(bmp)
}

// decodeAllQR returns the contents of the QR codes in the given image. The
// single-code reader always runs too: it can find a code that the several-code
// reader misses. The result may repeat a content.
func (s *Scanner) decodeAllQR(img image.Image) []string {
	bmp, err := gozxing.NewBinaryBitmapFromImage(img)
	if err != nil {
		return nil
	}

	var contents []string
	if result := decodeBitmap(bmp); result != nil {
		contents = append(contents, result.GetText())
	}

	// An error means that no code, or no further code, was found; the results
	// beside it are valid.
	found, _ := multiqrcode.NewQRCodeMultiReader().DecodeMultiple(bmp, decodeHints())
	for _, result := range found {
		contents = append(contents, result.GetText())
	}
	return contents
}

// decodeHints asks the readers for a slower, more thorough search.
func decodeHints() map[gozxing.DecodeHintType]interface{} {
	return map[gozxing.DecodeHintType]interface{}{
		gozxing.DecodeHintType_TRY_HARDER: true,
	}
}

// decodeBitmap decodes one QR code from the bitmap, or returns nil.
func decodeBitmap(bmp *gozxing.BinaryBitmap) *gozxing.Result {
	result, err := qrcode.NewQRCodeReader().Decode(bmp, decodeHints())
	if err != nil {
		return nil
	}
	return result
}

// cropImage returns a subregion of an image, moved to the origin. A region
// inside an RGBA image, which is what a screen capture is, shares its pixels
// with src; anything else is copied.
func cropImage(src image.Image, rect image.Rectangle) *image.RGBA {
	if rgba, ok := src.(*image.RGBA); ok && !rect.Empty() && rect.In(rgba.Rect) {
		return &image.RGBA{
			Pix:    rgba.Pix[rgba.PixOffset(rect.Min.X, rect.Min.Y):],
			Stride: rgba.Stride,
			Rect:   image.Rect(0, 0, rect.Dx(), rect.Dy()),
		}
	}

	dst := image.NewRGBA(image.Rect(0, 0, rect.Dx(), rect.Dy()))
	draw.Draw(dst, dst.Bounds(), src, rect.Min, draw.Src)
	return dst
}

// ScanImage scans an arbitrary image for QR codes.
func (s *Scanner) ScanImage(img image.Image) ([]*ScanResult, error) {
	results, err := s.scanImage(img, -1)
	if err != nil {
		return nil, err
	}

	if len(results) == 0 {
		return nil, ErrNoQRCodeFound
	}

	filtered := s.filterResults(results)

	if len(filtered) == 0 {
		return nil, ErrInvalidQRContent
	}

	return filtered, nil
}

// filterResults applies mode-based filtering to scan results.
// Scheme matching is case-insensitive per RFC 3986.
func (s *Scanner) filterResults(results []*ScanResult) []*ScanResult {
	if s.Mode == ScanModeAny {
		for _, r := range results {
			r.URI = r.RawContent
		}
		return results
	}

	prefix := schemeOTPAuth
	if s.Mode == ScanModePairing {
		prefix = schemePairing
	}
	prefixLen := len(prefix)

	var filtered []*ScanResult
	for _, r := range results {
		if len(r.RawContent) >= prefixLen &&
			strings.EqualFold(r.RawContent[:prefixLen], prefix) {
			r.URI = r.RawContent
			filtered = append(filtered, r)
		}
	}
	return filtered
}

// Quick scan functions for convenience.

// ScanScreenForOTP scans all displays and returns the first otpauth:// URI found.
func ScanScreenForOTP() (string, error) {
	scanner := NewScanner()
	results, err := scanner.ScanAllScreens()
	if err != nil {
		return "", err
	}
	return results[0].URI, nil
}

// ScanScreenForPairing scans all displays and returns the first xkey-pair:// URI found.
func ScanScreenForPairing() (string, error) {
	scanner := NewScanner()
	scanner.Mode = ScanModePairing
	results, err := scanner.ScanAllScreens()
	if err != nil {
		return "", err
	}
	return results[0].URI, nil
}
