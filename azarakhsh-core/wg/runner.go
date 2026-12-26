package wg

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Run starts the integrated Azarakhsh WireGuard tunnel + custom obfuscation bind + local SOCKS5 proxy.
// watchdogOn: re-open the UDP source port + re-send the handshake when it is not answered / the flow stalls (watchdog.go).
// statEvery > 0 prints the azx-wg-stat / azx-wg-ev diagnostics lines (see telemetry.go).
func Run(ctx context.Context, configPath, socksAddr string, roamInterval time.Duration, obfsEnabled, verbose bool, statEvery time.Duration, watchdogOn bool) error {
	if configPath == "" {
		return fmt.Errorf("missing -wg-conf config path")
	}
	cfg, err := ParseConfFile(configPath)
	if err != nil {
		return fmt.Errorf("parse config: %w", err)
	}
	ipc, err := cfg.IPCString()
	if err != nil {
		return fmt.Errorf("build ipc: %w", err)
	}
	addrs, err := cfg.Addresses()
	if err != nil {
		return fmt.Errorf("addresses: %w", err)
	}
	dns := cfg.DNSServers()
	mtu := cfg.MTU()
	if !cfg.HasExplicitMTU() {
		if eps := cfg.AllEndpoints(); len(eps) > 0 {
			mtu = DiscoverMTU(eps[0], cfg.ObfsKey() != "", mtu)
		}
	}

	logLevel := device.LogLevelError
	if verbose {
		logLevel = device.LogLevelVerbose
	}
	logger := device.NewLogger(logLevel, "azx-wg: ")

	tun, tnet, err := netstack.CreateNetTUN(addrs, dns, mtu)
	if err != nil {
		return fmt.Errorf("CreateNetTUN: %w", err)
	}
	var bind *ObfsBind
	if key := cfg.ObfsKey(); obfsEnabled && key != "" {
		codec, cerr := newFrameCodec(key)
		if cerr != nil {
			return fmt.Errorf("ObfsKey: %w", cerr)
		}
		bind = NewFramedBind(codec)
		log.Printf("azx-wg frame obfuscation ON (server must run: azarakhsh -mode wg-shim)")
	} else {
		bind = NewObfsBind(obfsEnabled)
		bind.awg = cfg.AWG()
	}
	mode := "plain"
	if bind.codec != nil {
		mode = "frame"
	} else if obfsEnabled {
		mode = "decoy"
	}
	tm := newTelemetry(mode)
	bind.tm = tm
	usage := newUsageTracker()
	setLiveUsage(usage, tm)
	defer setLiveUsage(nil, nil)
	if statEvery > 0 {
		ev("start", "mode=%s mtu=%d endpoint=%s keepalive=%s roam=%s", mode, mtu,
			strings.TrimSpace(cfg.peerParams["endpoint"]), cfg.peerParams["persistentkeepalive"], roamInterval)
	}
	bind.SetBackupEndpoints(cfg.AllEndpoints())
	dev := device.NewDevice(tun, bind, logger)
	if err := dev.IpcSet(ipc); err != nil {
		dev.Close()
		return fmt.Errorf("IpcSet: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return fmt.Errorf("Up: %w", err)
	}
	defer dev.Close()
	if statEvery > 0 {
		go tm.runReporter(ctx, statEvery, func() string {
			out, _ := dev.IpcGet()
			return out
		})
	}

	if peerIPC, removeIPC, ok := splitIPC(ipc); watchdogOn && ok {
		go runWatchdog(ctx,
			func() string { out, _ := dev.IpcGet(); return out },
			bind.Rebind,
			func() error {
				bind.RotateEndpoint()
				if err := dev.IpcSet(removeIPC); err != nil {
					return err
				}
				return dev.IpcSet(peerIPC)
			},
			func(plain bool) { bind.SetObfs(obfsEnabled && !plain) },
			obfsEnabled, bind.codec == nil, 0)
	}

	if roamInterval > 0 {
		probeTarget := net.JoinHostPort(dns[0].String(), "53")
		go func() {
			for {
				// Jitter roaming interval +/-30% so port-change cadence is unpredictable to DPI
				baseMs := roamInterval.Milliseconds()
				jitterMs := baseMs
				if baseMs > 1000 {
					minMs := (baseMs * 70) / 100
					span := (baseMs * 60) / 100
					jitterMs = minMs + int64(randInt(int(span)+1))
				}
				timer := time.NewTimer(time.Duration(jitterMs) * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					if err := bind.Rebind(); err != nil {
						log.Printf("azx-wg roam failed: %v", err)
					} else {
						go func() {
							pctx, pcancel := context.WithTimeout(ctx, 400*time.Millisecond)
							defer pcancel()
							if uc, uerr := tnet.DialContext(pctx, "udp", probeTarget); uerr == nil {
								_, _ = uc.Write([]byte{0})
								_ = uc.Close()
							}
						}()
						log.Printf("azx-wg roamed UDP source port")
					}
				}
			}
		}()
	}

	log.Printf("azx-wg listening SOCKS5 on %s (mtu=%d, obfs=%v, roam=%s)", socksAddr, mtu, obfsEnabled, roamInterval.String())
	return serveSocks5(ctx, socksAddr, tnet.DialContext, usage)
}
