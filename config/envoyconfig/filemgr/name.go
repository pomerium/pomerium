package filemgr

import (
	"fmt"
	"path/filepath"

	"github.com/zeebo/xxh3"
)

// GetFileNameWithBytesHash constructs a filename using a base filename and a hash of
// the data. For example: GetFileNameWithBytesHash("example.txt", []byte{...}) ==> "example-0123456789abcdef.txt"
func GetFileNameWithBytesHash(base string, data []byte) string {
	h := xxh3.Hash(data)
	ext := filepath.Ext(base)
	return fmt.Sprintf("%s-%016x%s", base[:len(base)-len(ext)], h, ext)
}
