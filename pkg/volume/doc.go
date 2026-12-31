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

// Package volume materializes APFS-backed persistent volumes (PVCs) for a pod.
// It is the durable counterpart to pkg/mount: where pkg/mount
// renders pod-ephemeral sources (configMap/secret/emptyDir/downwardAPI/projected)
// INTO the pod data volume — torn down with the pod — a PVC-backed dir lives at a
// STABLE per-claim path on the APFS storage root outside the pod tree and SURVIVES
// pod stop/restart/delete (ReclaimPolicy Retain).
//
// The path two repos agree on is k3sm.io/apis/storage/v1: the provisioner
// controller (k3sm) writes the bound PersistentVolume's local path as
// LocalPathClass.DataDir(namespace, claimName), and the Binder here resolves the
// same dir from the PodBox alone (namespace + the PVC source's claim_name) —
// runtimed never needs the PV object. The storage root is the same APFS volume as
// /var/lib/k3sm (kine's SQLite shares it), so seeding can clonefile-CoW and a
// runaway PVC can fill the datastore volume: capacity is not enforced vs free
// space (over-commit → write-time ENOSPC).
//
// The Binder empty-CREATEs a fresh claim's dir (the hot path — never a clonefile),
// and SEEDs-once from a StorageClass template only when one is configured, via the
// pkg/image Cloner (clonefile-CoW). It then symlinks each container mount of the
// claim into the pod rootfs so the confined pod reaches the persistent dir at its
// mount path, or that container's subPath of it; the symlink lives in the pod dir (removed on teardown) while its
// target does not. The Binder never deletes a PV dir — there is no volume-delete
// RPC and root-rmdir would bypass the pod SBPL deny-set (Retain only). The PV dir
// is added to the pod's SBPL write-scope by the caller (pkg/runtime → pkg/sandbox).
//
// A claim mount with a subPath is linked to that subdirectory or regular file of
// the claim. A missing one is created as a directory with the claim directory's
// owner, group and permission bits, or refused when the claim or the mount is
// read-only (ErrSubPathMissing). A subPath that is absolute, has a ".." segment
// or a character that is not printable, crosses a symlink in the claim
// (ErrSubPathNotPlain), even one that stays inside the claim, or differs from
// the name on disk in case or Unicode form (ErrSubPathSpelling) is refused. The
// kubelet follows such a link.
//
// Limitation: two containers of a Pod cannot mount different subPaths of claims,
// or a subPath and a whole claim, at one mount path, which Kubernetes allows; use
// the same subPath, or different mount paths (ErrMountPathConflict).
//
// Pods that share a claim are one trust domain. The mount is a link by name, so
// a pod that may write the claim can change what another pod's subPath names.
// CheckMounts looks again at every container start and re-attach, and finds a
// change made before it, not one made between two checks.
//
// Earlier versions linked the claim's root at mountPath/subPath.
// ClearOldSubPathLinks removes that link from a rootfs that is used again. It
// moves no data.
//
// A file is granted by its literal path, not as an open file. The pod cannot
// replace it by rename: it may not create a file beside it, nor remove or
// re-create its entry. When a writer outside the pod replaces it by rename, the
// link and the grant name the new file, where a kubelet bind mount keeps the
// old one; a descriptor the pod already holds stays on the old file.
//
// When every mount of a claim in the pod has a subPath, only those subPaths
// join the pod's SBPL scope; one mount of the whole claim, in any container,
// grants the whole claim. The scope is the pod's, not a container's: every
// container reaches every subPath the pod mounts. Data that containers must
// be kept from belongs on another claim, mounted by another pod.
//
// A link is placed without following one: every directory between the pod rootfs
// and the mount path is opened relative to the one above it, and a symlink on the
// way is refused (placeLink, ErrMountPathNotPlain).
package volume
