package filemgr

import (
	"os"
	"path/filepath"
	"testing"

	envoy_config_core_v3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"github.com/stretchr/testify/assert"
)

func Test(t *testing.T) {
	t.Parallel()

	t.Run("does not exist", func(t *testing.T) {
		t.Parallel()
		assert.NoError(t, NewManager(WithCacheDir(filepath.Join(t.TempDir(), "does-not-exist"))).ClearCache())
	})

	dir := t.TempDir()

	t.Run("bytes", func(t *testing.T) {
		mgr := NewManager(WithCacheDir(dir))
		ds := mgr.BytesDataSource("test.txt", []byte{1, 2, 3, 4, 5})
		firstPath := filepath.Join(dir, "test-59b68387649283c1.txt")
		assert.Equal(t, &envoy_config_core_v3.DataSource{
			Specifier: &envoy_config_core_v3.DataSource_Filename{
				Filename: firstPath,
			},
		}, ds)

		// Identical bytes reuse the same cached file.
		assert.Equal(t, ds, mgr.BytesDataSource("test.txt", []byte{1, 2, 3, 4, 5}))

		// Updated bytes write a new file without removing the old one.
		ds2 := mgr.BytesDataSource("test.txt", []byte{5, 4, 3, 2, 1})
		assert.NotEqual(t, firstPath, ds2.GetFilename())
		oldData, err := os.ReadFile(firstPath)
		assert.NoError(t, err)
		assert.Equal(t, []byte{1, 2, 3, 4, 5}, oldData)

		assert.NoError(t, mgr.ClearCache())
		_, err = os.Stat(firstPath)
		assert.ErrorIs(t, err, os.ErrNotExist)
		_, err = os.Stat(ds2.GetFilename())
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("file", func(t *testing.T) {
		tmpFilePath := filepath.Join(dir, "test.txt")
		_ = os.WriteFile(tmpFilePath, []byte("TEST1"), 0o777)

		mgr := NewManager(WithCacheDir(dir))

		ds := mgr.FileDataSource(tmpFilePath)
		assert.Equal(t, &envoy_config_core_v3.DataSource{
			Specifier: &envoy_config_core_v3.DataSource_Filename{
				Filename: filepath.Join(dir, "test-9fa7f5a220cac2c5.txt"),
			},
		}, ds)

		_ = os.WriteFile(tmpFilePath, []byte("TEST2"), 0o777)

		ds = mgr.FileDataSource(tmpFilePath)
		assert.Equal(t, &envoy_config_core_v3.DataSource{
			Specifier: &envoy_config_core_v3.DataSource_Filename{
				Filename: filepath.Join(dir, "test-cccc15fddee24c90.txt"),
			},
		}, ds)

		assert.NoError(t, mgr.ClearCache())
	})
}
