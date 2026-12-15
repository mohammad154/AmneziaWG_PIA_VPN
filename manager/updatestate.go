/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2022 WireGuard LLC. All Rights Reserved.
 */

package manager

import "log"

type UpdateState uint32

const (
	UpdateStateUnknown UpdateState = iota
	UpdateStateFoundUpdate
	UpdateStateUpdatesDisabledUnofficialBuild
)

var updateState = UpdateStateUpdatesDisabledUnofficialBuild

func checkForUpdates() {
	log.Println("Upstream updates are disabled for PIA AmneziaWG Finder")
	IPCServerNotifyUpdateFound(updateState)
}
