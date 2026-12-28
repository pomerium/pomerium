package envoyconfig

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	lua "github.com/yuin/gopher-lua"
)

func TestLuaCleanUpstream(t *testing.T) {
	t.Parallel()

	L := newLua(t)
	require.NoError(t, L.DoString(luascripts.CleanUpstream))

	check := func(t *testing.T, cookieName, input, want string) {
		t.Helper()
		headers := map[string]string{"content-type": "text/plain", "cookie": input}
		metadata := map[string]any{}
		if cookieName != "" {
			metadata["remove_pomerium_cookie"] = cookieName
		}
		handle := newLuaResponseHandle(L, headers, metadata, nil)
		require.NoError(t, L.CallByParam(lua.P{
			Fn:      L.GetGlobal("envoy_on_request"),
			Protect: true,
		}, handle))
		expected := map[string]string{"content-type": "text/plain"}
		if want != "" {
			expected["cookie"] = want
		}
		require.Equal(t, expected, headers, "input %q", input)
	}

	for _, tc := range []struct {
		name, input, want string
	}{
		{"preserve application spacing", "app=1 ;\t_pomerium=ey;\t_pomerium_other=1; keep \t=2", "app=1 ; _pomerium_other=1; keep \t=2"},
		{"preserve values", "app=aaa_pomerium=123; _pomerium=ey; other=\"a b\"; app=; pad=a==", "app=aaa_pomerium=123; other=\"a b\"; app=; pad=a=="},
		{"similar names", "_pomerium_other=1; _Pomerium=2; _pomerium=ey", "_pomerium_other=1; _Pomerium=2"},
		{"duplicates", "app=1;\t_pomerium=ey; \t_pomerium=ey2; keep=2", "app=1; keep=2"},
		{"whitespace after equals", "_pomerium= \tey; app=1", "app=1"},
		{"empty segments", ";; \t; _pomerium=; ;\tapp=1;\t;", "app=1"},
		{"no app cookies", " \t; _pomerium; _pomerium=\"ey\";\t", ""},
		{"empty field", "", ""},
		{"long padding", "app=1;" + strings.Repeat("\t ", 1024) + "_pomerium" + strings.Repeat(" \t", 1024) + "=ey", "app=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check(t, "_pomerium", tc.input, tc.want)
		})
	}

	t.Run("route without removal metadata", func(t *testing.T) {
		check(t, "", "app=1;\t_pomerium=ey", "app=1;\t_pomerium=ey")
	})

	t.Run("configured name is literal", func(t *testing.T) {
		check(t, "__Host-s.id+%", " __Host-s.id+% \t=ey; __Host-sXid+%=1; _pomerium=app", "__Host-sXid+%=1; _pomerium=app")
	})

	t.Run("Go session reader whitespace", func(t *testing.T) {
		padding := []string{"", " ", "\t", " \t ", "\t \t", "\r", "\n", "\r\n\t"}
		for _, left := range padding {
			for _, right := range padding {
				input := "app=1;" + left + "_pomerium" + right + "=ey; keep=2"
				req := &http.Request{Header: http.Header{"Cookie": {input}}}
				require.Len(t, req.CookiesNamed("_pomerium"), 1)
				check(t, "_pomerium", input, "app=1; keep=2")
			}
		}
	})

	t.Run("ambiguous whitespace", func(t *testing.T) {
		// Exercise bytes that may be rejected before the filter runs as well
		// as Unicode spaces and invisible format characters.
		for r := rune(0); r <= unicode.MaxRune; r++ {
			if !unicode.IsSpace(r) && !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				continue
			}
			ws := string(r)
			input := "app=1;" + ws + "_pomerium=ey; _pomerium" + ws + "=ey; _pome" + ws + "rium=ey; keep=2"
			check(t, "_pomerium", input, "app=1; keep=2")
		}
	})

	t.Run("valid application names", func(t *testing.T) {
		for i := 0; i < 128; i++ {
			name := "a" + string(rune(i)) + "b"
			if (&http.Cookie{Name: name}).Valid() == nil {
				check(t, "_pomerium", name+"=1; _pomerium=ey", name+"=1")
			}
		}
	})
}

func TestLuaLocalReplyContentType(t *testing.T) {
	t.Parallel()

	L := newLua(t)

	bs, err := luaFS.ReadFile("luascripts/local-reply-type.lua")
	require.NoError(t, err)

	err = L.DoString(string(bs))
	require.NoError(t, err)

	for _, tc := range []struct {
		contentType string
		accept      string
		expect      string
	}{
		{"", "text/html", "html"},
		{"", "application/json", "json"},
		{"", "text/plain", "plain"},
		{"", "text/plain,text/html", "plain"},
		{"", "text/plain;q=0.8,text/html;q=0.9", "html"},
		{"", "application/json;q=0.8,text/*;q=0.9", "html"},
		{"application/grpc", "", "grpc"},
	} {
		headers := map[string]string{
			"accept":       tc.accept,
			"content-type": tc.contentType,
		}
		dynamicMetadata := map[string]map[string]any{}
		handle := newLuaRequestHandle(L, headers, dynamicMetadata)

		err = L.CallByParam(lua.P{
			Fn:      L.GetGlobal("envoy_on_request"),
			NRet:    0,
			Protect: true,
		}, handle)
		require.NoError(t, err)
		assert.Equal(t, map[string]map[string]any{
			"envoy.filters.http.lua": {
				"pomerium_local_reply_type": tc.expect,
			},
		}, dynamicMetadata)
	}
}

func TestLuaRewriteHeaders(t *testing.T) {
	t.Parallel()

	L := newLua(t)

	bs, err := luaFS.ReadFile("luascripts/rewrite-headers.lua")
	require.NoError(t, err)

	err = L.DoString(string(bs))
	require.NoError(t, err)

	headers := map[string]string{
		"Location": "https://domain-with-dashes:8080/two/some/uri/",
	}
	metadata := map[string]any{
		"rewrite_response_headers": []any{
			map[string]any{
				"header": "Location",
				"prefix": "https://domain-with-dashes:8080/two/",
				"value":  "https://frontend/one/",
			},
			map[string]any{
				"header": "SomeOtherHeader",
				"prefix": "x",
				"value":  "y",
			},
		},
	}
	handle := newLuaResponseHandle(L, headers, metadata, nil)

	err = L.CallByParam(lua.P{
		Fn:      L.GetGlobal("envoy_on_response"),
		NRet:    0,
		Protect: true,
	}, handle)
	require.NoError(t, err)

	assert.Equal(t, "https://frontend/one/some/uri/", headers["Location"])
}

func TestLuaRejectPathSemicolons(t *testing.T) {
	t.Parallel()

	L := newLua(t)

	bs, err := luaFS.ReadFile("luascripts/reject-path-semicolons.lua")
	require.NoError(t, err)

	err = L.DoString(string(bs))
	require.NoError(t, err)

	for _, tc := range []struct {
		path   string
		reject bool
	}{
		{"/", false},
		{"/public/hello.txt", false},
		{"/search?a=1;b=2", false},
		{"/search?q=%3B", false},
		{"/search?q=%3b", false},
		{"/file%3Bname", true},
		{"/file%3bname", true},
		{"/public/..%3B/admin/secret.txt", true},
		{"/public/..;/admin/secret.txt", true},
		{"/admin;x=y/secret.txt", true},
		{"/index.html;jsessionid=1234", true},
		{"/heroes;id=15?a=1", true},
		{";", true},
	} {
		headers := map[string]string{":path": tc.path}
		var responded []any
		handle := newLuaType(L, map[string]lua.LGFunction{
			"headers": func(L *lua.LState) int {
				L.Push(newLuaHeaders(L, headers))
				return 1
			},
			"respond": func(L *lua.LState) int {
				_ = L.CheckTable(1)
				responded = []any{fromLua(L, L.CheckTable(2)), L.CheckString(3)}
				return 0
			},
		})

		err = L.CallByParam(lua.P{
			Fn:      L.GetGlobal("envoy_on_request"),
			NRet:    0,
			Protect: true,
		}, handle)
		require.NoError(t, err)

		if tc.reject {
			if assert.Len(t, responded, 2, "expected %q to be rejected", tc.path) {
				assert.Equal(t, "400", responded[0].(map[string]any)[":status"])
			}
		} else {
			assert.Nil(t, responded, "expected %q to be allowed", tc.path)
		}
	}

	// requests without a path, such as CONNECT, are allowed
	handle := newLuaRequestHandle(L, map[string]string{}, map[string]map[string]any{})
	err = L.CallByParam(lua.P{
		Fn:      L.GetGlobal("envoy_on_request"),
		NRet:    0,
		Protect: true,
	}, handle)
	require.NoError(t, err)
}

func newLua(t *testing.T) *lua.LState {
	L := lua.NewState()
	t.Cleanup(L.Close)

	L.SetGlobal("print", L.NewFunction(func(L *lua.LState) int {
		var args []any
		top := L.GetTop()
		for i := 1; i <= top; i++ {
			args = append(args, fromLua(L, L.Get(i)))
		}
		t.Log(args...)
		return 0
	}))

	return L
}

func newLuaRequestHandle(L *lua.LState,
	headers map[string]string,
	dynamicMetadata map[string]map[string]any,
) lua.LValue {
	return newLuaType(L, map[string]lua.LGFunction{
		"headers": func(L *lua.LState) int {
			L.Push(newLuaHeaders(L, headers))
			return 1
		},
		"streamInfo": func(L *lua.LState) int {
			L.Push(newLuaStreamInfo(L, dynamicMetadata))
			return 1
		},
	})
}

func newLuaResponseHandle(L *lua.LState,
	headers map[string]string,
	metadata map[string]any,
	dynamicMetadata map[string]map[string]any,
) lua.LValue {
	return newLuaType(L, map[string]lua.LGFunction{
		"headers": func(L *lua.LState) int {
			L.Push(newLuaHeaders(L, headers))
			return 1
		},
		"metadata": func(L *lua.LState) int {
			L.Push(newLuaMetadata(L, metadata))
			return 1
		},
		"streamInfo": func(L *lua.LState) int {
			L.Push(newLuaStreamInfo(L, dynamicMetadata))
			return 1
		},
	})
}

func newLuaHeaders(L *lua.LState, headers map[string]string) lua.LValue {
	typ := L.NewTable()
	L.SetFuncs(typ, map[string]lua.LGFunction{
		"getNumValues": func(L *lua.LState) int {
			_, ok := headers[L.CheckString(2)]
			if ok {
				L.Push(lua.LNumber(1))
			} else {
				L.Push(lua.LNumber(0))
			}
			return 1
		},
		"getAtIndex": func(L *lua.LState) int {
			value, ok := headers[L.CheckString(2)]
			if !ok || L.CheckInt(3) != 0 {
				return 0
			}
			L.Push(lua.LString(value))
			return 1
		},
		"add": func(L *lua.LState) int {
			key := L.CheckString(2)
			if _, ok := headers[key]; ok {
				L.RaiseError("unexpected duplicate header %q", key)
			}
			headers[key] = L.CheckString(3)
			return 0
		},
		"get": func(L *lua.LState) int {
			_ = L.CheckTable(1)
			key := L.CheckString(2)

			str, ok := headers[key]
			if !ok {
				L.Push(lua.LNil)
				return 0
			}

			L.Push(lua.LString(str))
			return 1
		},
		"remove": func(L *lua.LState) int {
			_ = L.CheckTable(1)
			key := L.CheckString(2)
			delete(headers, key)
			return 0
		},
		"replace": func(L *lua.LState) int {
			_ = L.CheckTable(1)
			key := L.CheckString(2)
			value := L.CheckString(3)

			headers[key] = value

			return 0
		},
	})
	L.SetField(typ, "__index", typ)

	tbl := L.NewTable()
	L.SetMetatable(tbl, typ)
	return tbl
}

func newLuaMetadata(L *lua.LState, metadata map[string]any) lua.LValue {
	return newLuaType(L, map[string]lua.LGFunction{
		"get": func(L *lua.LState) int {
			_ = L.CheckTable(1)
			key := L.CheckString(2)

			obj, ok := metadata[key]
			if !ok {
				L.Push(lua.LNil)
				return 0
			}

			L.Push(toLua(L, obj))
			return 1
		},
	})
}

func newLuaDynamicMetadata(L *lua.LState, metadata map[string]map[string]any) lua.LValue {
	return newLuaType(L, map[string]lua.LGFunction{
		"get": func(L *lua.LState) int {
			_ = L.CheckTable(1)
			key := L.CheckString(2)

			obj, ok := metadata[key]
			if !ok {
				L.Push(lua.LNil)
				return 0
			}

			L.Push(toLua(L, obj))
			return 1
		},
		"set": func(L *lua.LState) int {
			_ = L.CheckTable(1)
			filterName := L.CheckString(2)
			key := L.CheckString(3)
			value := L.CheckAny(4)

			m, ok := metadata[filterName]
			if !ok {
				m = make(map[string]any)
				metadata[filterName] = m
			}
			m[key] = fromLua(L, value)

			return 0
		},
	})
}

func newLuaStreamInfo(L *lua.LState, dynamicMetadata map[string]map[string]any) lua.LValue {
	return newLuaType(L, map[string]lua.LGFunction{
		"dynamicMetadata": func(L *lua.LState) int {
			L.Push(newLuaDynamicMetadata(L, dynamicMetadata))
			return 1
		},
	})
}

func newLuaType(L *lua.LState, funcs map[string]lua.LGFunction) lua.LValue {
	typ := L.NewTable()
	L.SetFuncs(typ, funcs)
	L.SetField(typ, "__index", typ)

	tbl := L.NewTable()
	L.SetMetatable(tbl, typ)
	return tbl
}

func fromLua(L *lua.LState, v lua.LValue) any {
	switch v.Type() {
	case lua.LTNil:
		return nil
	case lua.LTBool:
		return bool(v.(lua.LBool))
	case lua.LTNumber:
		return float64(v.(lua.LNumber))
	case lua.LTString:
		return string(v.(lua.LString))
	case lua.LTTable:
		a := []any{}
		m := map[string]any{}
		v.(*lua.LTable).ForEach(func(key, value lua.LValue) {
			if key.Type() == lua.LTNumber {
				a = append(a, fromLua(L, value))
			} else {
				m[lua.LVAsString(key)] = fromLua(L, value)
			}
		})
		if len(a) > 0 {
			return a
		}
		return m
	default:
		panic("not supported")
	}
}

func toLua(L *lua.LState, obj any) lua.LValue {
	// send the object through JSON to remove custom types
	var normalized any
	bs, err := json.Marshal(obj)
	if err != nil {
		panic(err)
	}
	err = json.Unmarshal(bs, &normalized)
	if err != nil {
		panic(err)
	}

	if normalized == nil {
		return lua.LNil
	}

	switch t := normalized.(type) {
	case []any:
		tbl := L.NewTable()
		for _, v := range t {
			tbl.Append(toLua(L, v))
		}
		return tbl
	case map[string]any:
		tbl := L.NewTable()
		for k, v := range t {
			L.SetField(tbl, k, toLua(L, v))
		}
		return tbl
	case bool:
		return lua.LBool(t)
	case float64:
		return lua.LNumber(t)
	case string:
		return lua.LString(t)
	default:
		panic(fmt.Sprintf("%T not supported for toLua", obj))
	}
}
