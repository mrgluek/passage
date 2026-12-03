//go:build ios

package tunnel

// irohSupported is false on iOS: the helper needs a child process.
const irohSupported = false
