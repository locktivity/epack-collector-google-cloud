// Package schema embeds the collector's schema files:
//
//   - the JSON Schema of its artifact, which the collector checks its
//     output against when it emits
//   - the methods for its cloud-posture file
//   - the JSON Schema of its config, which the SDK checks the config
//     against before Run
//   - the description of each collection level, which --describe prints
//   - its trace map, which the SDK writes into the build file of every
//     pack
package schema

import (
	_ "embed"
	"encoding/json"
)

// Artifact is the schema in v1.0.0.json.
//
//go:embed v1.0.0.json
var Artifact []byte

// methods is methods.json. It holds, for each normalized file the collector
// writes, one plain sentence for each value it writes without copying it
// from the detailed artifact, on how it measures it.
//
//go:embed methods.json
var methods []byte

// Methods returns the sentences in methods.json for
// componentsdk.CollectorSpec.Methods, keyed by schema ID. The SDK writes
// each one as the x-epack-method of its field in the SDK's own schema.
func Methods() map[string]map[string]string {
	var bySchema map[string]map[string]string
	if err := json.Unmarshal(methods, &bySchema); err != nil {
		panic("docs/schema/methods.json: " + err.Error())
	}
	return bySchema
}

// Config is the schema in config.json, which the SDK checks the collector's
// config against before Run.
//
//go:embed config.json
var Config []byte

// Levels is levels.json. It describes the trust, audit, and internal levels
// and the access each one needs. --describe prints it in the collector's
// manifest.
//
//go:embed levels.json
var Levels []byte

// TraceMap is the map in trace-map.json, which links each field of the
// artifact to the calls and the code behind it. `make trace-map` rewrites it.
//
//go:embed trace-map.json
var TraceMap []byte
