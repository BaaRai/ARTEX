package agent

import (
	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/artex/llmmeta"
)

func attachModelMetrics(opts *agentcore.Options) error {
	attachPrefixCache(opts)
	opts.Deps = llmmeta.MeterDeps(opts.Deps, opts.Provider)
	opts.Provider = llmmeta.ForPurpose(opts.Provider, "transcript_summary")
	attachNormaTrust(opts)
	return attachWebFetchPolicy(opts)
}
