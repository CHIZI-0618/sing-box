//go:build with_ebpf && (linux || android)

package ebpf

import (
	"slices"
	"strings"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"
	E "github.com/sagernet/sing/common/exceptions"
)

const androidUserRange = 100000

type androidUIDOptions struct {
	includeAndroidUser []int
	includePackage     []string
	excludePackage     []string
}

func newAndroidUIDOptions(options option.EBPFLocalOptions) *androidUIDOptions {
	if !hasAndroidUIDOptions(options) {
		return nil
	}
	return &androidUIDOptions{
		includeAndroidUser: slices.Clone(options.IncludeAndroidUser),
		includePackage:     slices.Clone(options.IncludePackage),
		excludePackage:     slices.Clone(options.ExcludePackage),
	}
}

func (i *Inbound) resolveAndroidUIDPolicy() error {
	packageManager := i.networkManager.PackageManager()
	if (len(i.androidUIDOptions.includePackage) > 0 || len(i.androidUIDOptions.excludePackage) > 0) && packageManager == nil {
		return E.New("Android package manager is unavailable")
	}
	warnSharedUID := make(map[uint32]struct{})
	i.inspectAndroidPackages(packageManager, "include", i.androidUIDOptions.includePackage, warnSharedUID)
	i.inspectAndroidPackages(packageManager, "exclude", i.androidUIDOptions.excludePackage, warnSharedUID)
	tunOptions := tun.Options{
		IncludeUID:         slices.Clone(i.localPolicy.IncludeUID),
		ExcludeUID:         slices.Clone(i.localPolicy.ExcludeUID),
		IncludeAndroidUser: slices.Clone(i.androidUIDOptions.includeAndroidUser),
		IncludePackage:     slices.Clone(i.androidUIDOptions.includePackage),
		ExcludePackage:     slices.Clone(i.androidUIDOptions.excludePackage),
		Logger:             i.logger,
	}
	tunOptions.BuildAndroidRules(packageManager)
	i.localPolicy.IncludeUID = tunOptions.IncludeUID
	i.localPolicy.ExcludeUID = tunOptions.ExcludeUID
	return nil
}

func (i *Inbound) inspectAndroidPackages(packageManager tun.PackageManager, mode string, packageNames []string, warnedSharedUID map[uint32]struct{}) {
	for _, packageName := range packageNames {
		packageID, loaded := packageManager.IDBySharedPackage(packageName)
		if !loaded {
			packageID, loaded = packageManager.IDByPackage(packageName)
		}
		if !loaded {
			i.logger.Warn(
				mode, "_package not found at startup: ", packageName,
				"; restart sing-box after the package is installed or its UID changes",
			)
			continue
		}
		if _, warned := warnedSharedUID[packageID]; warned {
			continue
		}
		sharedPackages, loaded := packageManager.PackagesByID(packageID)
		if !loaded || len(sharedPackages) < 2 {
			continue
		}
		warnedSharedUID[packageID] = struct{}{}
		i.logger.Warn(
			"Android packages [", strings.Join(sharedPackages, ", "), "] share UID ", packageID,
			"; eBPF UID policy applies to all of them",
		)
	}
}
