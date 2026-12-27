// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Yazdan Samari
#pragma once

// For copies that were installed with install.sh. Both return the exit code:
// 0 = done, 1 = failed, 3 = this copy was not installed that way.
int self_update();
int self_uninstall(bool settings_too);
