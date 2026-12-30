//
// Copyright © 2026 Nubificus Ltd.
//
// This file is part of urunc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

package urunce2etesting

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

var uidGIDGuardCases = []struct {
	name string
	uid  int
	gid  int
	want bool
}{
	{"both zero", 0, 0, false},
	{"uid only", 1000, 0, true},
	{"gid only", 0, 1000, true},
	{"both non-zero", 1000, 1000, true},
}

func checkUserFlag(t *testing.T, cmd string, uid int, gid int, want bool) {
	t.Helper()
	flag := fmt.Sprintf("-u %d:%d", uid, gid)
	if got := strings.Contains(cmd, flag); got != want {
		t.Errorf("command %q contains %q = %v, want %v", cmd, flag, got, want)
	}
}

func TestCommonNewContainerCmdUIDGIDGuard(t *testing.T) {
	for _, tc := range uidGIDGuardCases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := commonNewContainerCmd(containerTestArgs{UID: tc.uid, GID: tc.gid})
			checkUserFlag(t, cmd, tc.uid, tc.gid, tc.want)
		})
	}
}

func TestCtrNewContainerCmdUIDGIDGuard(t *testing.T) {
	for _, tc := range uidGIDGuardCases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := ctrNewContainerCmd(containerTestArgs{UID: tc.uid, GID: tc.gid})
			checkUserFlag(t, cmd, tc.uid, tc.gid, tc.want)
		})
	}
}

func TestCrictlNewContainerConfigUIDGIDGuard(t *testing.T) {
	for _, tc := range uidGIDGuardCases {
		t.Run(tc.name, func(t *testing.T) {
			path, err := crictlNewContainerConfig(t.TempDir(), containerTestArgs{UID: tc.uid, GID: tc.gid})
			if err != nil {
				t.Fatalf("crictlNewContainerConfig() error = %v", err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("reading config: %v", err)
			}
			var config map[string]any
			if err := json.Unmarshal(data, &config); err != nil {
				t.Fatalf("unmarshalling config: %v", err)
			}
			linux, _ := config["linux"].(map[string]any)
			security_context, _ := linux["security_context"].(map[string]any)
			for field, wantValue := range map[string]int{"run_as_user": tc.uid, "run_as_group": tc.gid} {
				raw, ok := security_context[field]
				if ok != tc.want {
					t.Errorf("%s present = %v, want %v; config: %s", field, ok, tc.want, data)
					continue
				}
				if ok == false {
					continue
				}
				entry, _ := raw.(map[string]any)
				value, _ := entry["value"].(float64)
				if int(value) != wantValue {
					t.Errorf("%s value = %v, want %d", field, value, wantValue)
				}
			}
		})
	}
}
