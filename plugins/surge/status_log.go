// SPDX-License-Identifier: AGPL-3.0-only

package surge

import (
	surgeapi "github.com/daeuniverse/dae/plugins/surge/api"
	log "github.com/sirupsen/logrus"
)

func logModuleStatus(status surgeapi.SurgeStatus, logger *log.Entry, instanceID string) {
	if logger == nil {
		return
	}
	for _, runtime := range status.Runtimes {
		if n := runtime.NodeJS; n != nil && n.CgroupUnavailableReason != "" {
			logger.WithFields(log.Fields{"plugin_instance": instanceID, "reason": n.CgroupUnavailableReason}).
				Warn("Preparing Surge Node.js workers with degraded memory limits: only V8 old space is capped")
		}
	}
	for _, module := range status.Modules {
		logger.WithFields(log.Fields{
			"plugin_instance": instanceID, "module": module.Name,
			"state": module.State, "scripts": module.Scripts,
		}).Info("Surge module loaded")
	}
}
