package envoyconfig

import (
	"embed"
	"io/fs"
)

//go:embed luascripts
var luaFS embed.FS

var luascripts struct {
	CleanUpstream                string
	RemoveImpersonateHeaders     string
	SetImpersonateHeaders        string
	RewriteHeaders               string
	SetClientCertificateMetadata string
	LocalReplyType               string
	RejectPathSemicolons         string
	ProtectOrigin                string
}

func init() {
	fileToField := map[string]*string{
		"luascripts/clean-upstream.lua":                  &luascripts.CleanUpstream,
		"luascripts/remove-impersonate-headers.lua":      &luascripts.RemoveImpersonateHeaders,
		"luascripts/set-impersonate-headers.lua":         &luascripts.SetImpersonateHeaders,
		"luascripts/rewrite-headers.lua":                 &luascripts.RewriteHeaders,
		"luascripts/set-client-certificate-metadata.lua": &luascripts.SetClientCertificateMetadata,
		"luascripts/local-reply-type.lua":                &luascripts.LocalReplyType,
		"luascripts/reject-path-semicolons.lua":          &luascripts.RejectPathSemicolons,
		"luascripts/protect-origin.lua":                  &luascripts.ProtectOrigin,
	}

	err := fs.WalkDir(luaFS, "luascripts", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			return nil
		}

		bs, err := luaFS.ReadFile(p)
		if err != nil {
			return err
		}

		if ptr, ok := fileToField[p]; ok {
			*ptr = string(bs)
		}

		return nil
	})
	if err != nil {
		panic(err)
	}
}
