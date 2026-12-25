// Package exitcli is what the exit commands share: their key files and the
// periodic session counts.
package exitcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mrgluek/passage/core/internal/handshake"
)

// publicPrefix marks a printed public key; the publisher takes it in this form
// only, so that a private key is not pasted for it.
const publicPrefix = "exit-public:"

// GenKey runs "genkey <file>": it writes a new private key to file, which must
// not exist yet, readable by its owner only, and prints the public key.
func GenKey(args []string, out io.Writer) error {
	if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: genkey <new key file>")
	}
	key, err := handshake.GenerateKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return errors.New("the key file already exists")
	}
	if err != nil {
		return errors.New("cannot create the key file")
	}
	_, err = f.WriteString(key.Encode() + "\n")
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		os.Remove(args[0])
		return errors.New("cannot write the key file")
	}
	_, err = fmt.Fprintln(out, publicPrefix+key.Public().String())
	return err
}

// ReadKeys reads the private keys written by GenKey.
func ReadKeys(paths []string) ([]handshake.PrivateKey, error) {
	var keys []handshake.PrivateKey
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("cannot read exit key")
		}
		key, err := handshake.ParsePrivateKey(strings.TrimSpace(string(data)))
		if err != nil {
			return nil, errors.New("invalid exit key")
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// Report writes line every interval until ctx ends. An interval of zero
// writes nothing.
func Report(ctx context.Context, every time.Duration, out io.Writer, line func() string) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			fmt.Fprintln(out, line())
		}
	}
}
