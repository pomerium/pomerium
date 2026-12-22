package bucket

import (
	"context"
	"crypto/cipher"
	"crypto/md5" //nolint:gosec // see checksum
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/storage"
	"github.com/aws/aws-sdk-go-v2/feature/s3/transfermanager"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

	"github.com/pomerium/pomerium/pkg/cryptutil"
)

// checksum is the MD5 of an object's stored bytes. The providers report it in
// listings, so a poll finds changed objects without reading them.
type checksum [md5.Size]byte

func checksumOf(data []byte) checksum {
	return md5.Sum(data) //nolint:gosec // change detection, not security
}

// errConflict reports that a conditional write lost to a concurrent writer.
var errConflict = errors.New("bucket: object changed concurrently")

type provider int

const (
	emulated provider = iota
	gcs
	s3Provider
)

// objects reads and writes encrypted objects. Conditional writes use the
// provider's native preconditions: the generation on Google Cloud Storage and
// the ETag on S3. Other providers (mem://, file://) emulate them with a lock
// that only holds within one process, so they are suitable for tests only.
type objects struct {
	bucket   *blob.Bucket
	aead     cipher.AEAD
	provider provider
}

// emulatedMu serializes writes to buckets without native preconditions.
var emulatedMu sync.Mutex

func newObjects(bucket *blob.Bucket, aead cipher.AEAD) *objects {
	o := &objects{bucket: bucket, aead: aead}
	var gcsClient *storage.Client
	var s3Client *s3.Client
	switch {
	case bucket.As(&gcsClient):
		o.provider = gcs
	case bucket.As(&s3Client):
		o.provider = s3Provider
	}
	return o
}

// precondition constrains a write. A nil precondition writes unconditionally.
type precondition struct {
	// exists is false to require that the object does not exist.
	exists bool
	// sum is the MD5 of the stored bytes the writer last observed.
	sum checksum
}

// read returns the decrypted object and the MD5 of its stored bytes. The sum
// is set whenever the object was read, even if it cannot be decrypted.
func (o *objects) read(ctx context.Context, key string) (plaintext []byte, sum checksum, err error) {
	data, err := o.bucket.ReadAll(ctx, key)
	if err != nil {
		return nil, sum, err
	}
	sum = checksumOf(data)
	plaintext, err = cryptutil.Decrypt(o.aead, data, []byte(key))
	if err != nil {
		return nil, sum, fmt.Errorf("bucket: decrypt %s: %w", key, err)
	}
	return plaintext, sum, nil
}

func (o *objects) write(ctx context.Context, key string, plaintext []byte, cond *precondition) (checksum, error) {
	data := cryptutil.Encrypt(o.aead, plaintext, []byte(key))
	opts := &blob.WriterOptions{ContentType: "application/octet-stream"}
	if o.provider == emulated {
		emulatedMu.Lock()
		defer emulatedMu.Unlock()
	}
	if cond != nil && !cond.exists {
		opts.IfNotExist = true
	} else if cond != nil {
		attrs, err := o.bucket.Attributes(ctx, key)
		if gcerrors.Code(err) == gcerrors.NotFound {
			return checksum{}, errConflict
		} else if err != nil {
			return checksum{}, err
		}
		if toSum(attrs.MD5) != cond.sum {
			return checksum{}, errConflict
		}
		var gcsAttrs storage.ObjectAttrs
		etag := attrs.ETag
		attrs.As(&gcsAttrs)
		opts.BeforeWrite = func(as func(any) bool) error {
			switch o.provider {
			case gcs:
				var h **storage.ObjectHandle
				if !as(&h) {
					return errors.New("bucket: gcs object handle unavailable")
				}
				*h = (*h).If(storage.Conditions{GenerationMatch: gcsAttrs.Generation})
			case s3Provider:
				var in *transfermanager.UploadObjectInput
				if !as(&in) {
					return errors.New("bucket: s3 upload input unavailable")
				}
				in.IfMatch = &etag
			}
			return nil
		}
	}

	var err error
	for attempt := 0; ; attempt++ {
		err = o.bucket.WriteAll(ctx, key, data, opts)
		if gcerrors.Code(err) != gcerrors.ResourceExhausted || attempt == 3 {
			break
		}
		// Google Cloud Storage allows about one mutation per second per object.
		select {
		case <-ctx.Done():
			return checksum{}, ctx.Err()
		case <-time.After(time.Second << attempt):
		}
	}
	if gcerrors.Code(err) == gcerrors.FailedPrecondition {
		return checksum{}, errConflict
	} else if err != nil {
		return checksum{}, err
	}
	return checksumOf(data), nil
}

type listed struct {
	key     string
	sum     checksum
	modTime time.Time
}

func (o *objects) list(ctx context.Context, prefix string) ([]listed, error) {
	return o.listAfter(ctx, prefix, "")
}

func (o *objects) listAfter(ctx context.Context, prefix, startAfter string) ([]listed, error) {
	opts := &blob.ListOptions{Prefix: prefix}
	if startAfter != "" {
		opts.BeforeList = func(as func(any) bool) error {
			switch o.provider {
			case gcs:
				var q *storage.Query
				if as(&q) {
					// PrefixedBucket prepends the bucket URL prefix to q.Prefix
					// before calling BeforeList, but leaves StartOffset raw.
					bucketPrefix := strings.TrimSuffix(q.Prefix, prefix)
					q.StartOffset = bucketPrefix + startAfter
				}
			case s3Provider:
				var in *s3.ListObjectsV2Input
				if as(&in) && in.ContinuationToken == nil {
					var bucketPrefix string
					if in.Prefix != nil {
						bucketPrefix = strings.TrimSuffix(*in.Prefix, prefix)
					}
					sa := bucketPrefix + startAfter
					in.StartAfter = &sa
				}
			}
			return nil
		}
	}
	var out []listed
	it := o.bucket.List(opts)
	for {
		obj, err := it.Next(ctx)
		if errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		if startAfter != "" && obj.Key <= startAfter {
			continue
		}
		out = append(out, listed{key: obj.Key, sum: toSum(obj.MD5), modTime: obj.ModTime})
	}
}

func (o *objects) delete(ctx context.Context, key string) error {
	err := o.bucket.Delete(ctx, key)
	if gcerrors.Code(err) == gcerrors.NotFound {
		return nil
	}
	return err
}

func toSum(b []byte) (sum checksum) {
	copy(sum[:], b)
	return sum
}
