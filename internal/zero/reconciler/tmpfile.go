package reconciler

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// ReadWriteSeekCloser is a file that can be read, written, seeked, and closed.
type ReadWriteSeekCloser interface {
	io.ReadWriteSeeker
	io.Closer
}

// GetTmpFile returns a temporary file for the reconciler to use.
// TODO: encrypt contents to ensure encryption at rest
func (c *service) GetTmpFile(key string) (ReadWriteSeekCloser, error) {
	fd, err := os.CreateTemp(c.config.tmpDir, fmt.Sprintf("pomerium-bundle-%s", key))
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	return &tmpFile{File: fd}, nil
}

type tmpFile struct {
	*os.File
}

func (f *tmpFile) Close() error {
	return errors.Join(f.File.Close(), os.Remove(f.File.Name()))
}
