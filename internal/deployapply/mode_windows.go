// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 FSKY <development@fsky.io>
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

//go:build windows

package deployapply

import "io/fs"

// ModeDiffers reports whether a file with permission bits have needs a chmod
// to get want. Windows keeps only the read-only attribute, which the owner
// write bit maps to, so the other bits never count.
func ModeDiffers(have, want fs.FileMode) bool {
	return have&0o200 != want&0o200
}
