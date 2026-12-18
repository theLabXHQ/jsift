// Package tsx turns TypeScript and JSX into plain JavaScript (types
// stripped, JSX compiled) with a source map, so the JS evaluator can run
// on it and findings map back to the original file. It uses esbuild's
// public transform API, which also builds for WASM. Pure code, no I/O.
package tsx

import (
	"path"
	"strings"

	"github.com/evanw/esbuild/pkg/api"

	"github.com/theLabXHQ/jsift/core/sourcemap"
)

// Loader returns the esbuild loader for a file name, or "" for plain JS.
func Loader(name string) api.Loader {
	switch strings.ToLower(path.Ext(strings.SplitN(name, "?", 2)[0])) {
	case ".ts", ".mts", ".cts":
		return api.LoaderTS
	case ".tsx":
		return api.LoaderTSX
	case ".jsx":
		return api.LoaderJSX
	}
	return api.LoaderNone
}

// Transform compiles src. ok is false when esbuild reports errors (the
// caller then scans the original with the token fallback).
func Transform(src []byte, loader api.Loader) (js []byte, sm *sourcemap.Map, ok bool) {
	res := api.Transform(string(src), api.TransformOptions{
		Loader:            loader,
		Sourcemap:         api.SourceMapExternal,
		Target:            api.ESNext,
		Format:            api.FormatDefault,
		KeepNames:         true,
		MinifySyntax:      false,
		MinifyWhitespace:  false,
		MinifyIdentifiers: false,
		LogLevel:          api.LogLevelSilent,
		JSX:               api.JSXTransform,
		// Lower decorators instead of passing them through. Left alone,
		// an @Injectable() stays in the output, the JS parser rejects it
		// and the whole file falls back to the token scan - so every
		// Angular or NestJS file lost its property and call names, and
		// with them every detector that is gated on one.
		TsconfigRaw: `{"compilerOptions":{"experimentalDecorators":true}}`,
	})
	if len(res.Errors) > 0 {
		return nil, nil, false
	}
	m, err := sourcemap.Parse(res.Map)
	if err != nil {
		return res.Code, nil, true
	}
	return res.Code, m, true
}
