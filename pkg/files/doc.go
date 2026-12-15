/*
Copyright The k3sm Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package files is the read-only scanner behind `k3sm files usage` and
// `k3sm files orphans`: it splits the runtime's data root into classes with
// logical byte totals and entry counts, and lists the pod roots under the pods
// root as records a caller can compare with the cluster's pods.
//
// It only reads. Nothing is opened for writing, created, chmodded or removed,
// so the scanner can run as root over a tree the service user owns. Pod trees
// are hostile input: a pod can write any name and any symlink into its own
// directory. The walk therefore opens every directory relative to its parent
// with O_NOFOLLOW, never follows a symlink, never crosses onto another device,
// and is bounded by an entry count and a duration. Of the names under the pods
// root only those that pass the pod ID validation (image.ParsePodID) are ever
// returned; any other name is counted as skipped and never reported.
//
// The layout comes from the packages that own it: the pods root and the image
// store's directories from pkg/image, the daemon-private trees from
// pkg/sandbox, the PV storage root from the storage API's default base path.
package files
