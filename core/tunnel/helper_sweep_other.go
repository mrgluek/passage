//go:build windows || android || ios

package tunnel

// SweepStaleHelpers does nothing here: Windows ends helpers with a job
// object, Android with the app process, and iOS has no helper.
func SweepStaleHelpers(string, string) int { return 0 }
