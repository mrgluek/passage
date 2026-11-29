//go:build windows || android

package tunnel

// SweepStaleHelpers does nothing here: Windows ends helpers with a job
// object, and Android with the app process.
func SweepStaleHelpers(string, string) int { return 0 }
