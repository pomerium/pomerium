package filemgr

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zeebo/xxh3"
)

// GetFileNameWithBytesHash constructs a filename using a base filename and a hash of
// the data. For example: GetFileNameWithBytesHash("example.txt", []byte{...}) ==> "example-abcd1234.txt"
func GetFileNameWithBytesHash(base string, data []byte) string {
	h := xxh3.Hash(data)
	he := strings.ToUpper(strconv.FormatUint(h, 36))
	ext := filepath.Ext(base)
	return fmt.Sprintf("%s-%x%s", base[:len(base)-len(ext)], he, ext)
}
