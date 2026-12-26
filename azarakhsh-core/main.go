package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"runtime/debug"
	"syscall"
	"time"

	"azarakhsh-core/carrier"
	"azarakhsh-core/dnstunnel"
	"azarakhsh-core/gas"
	"azarakhsh-core/router"
	"azarakhsh-core/scanner"
	"azarakhsh-core/server"
	"azarakhsh-core/socks"
	"azarakhsh-core/tgx"
	"azarakhsh-core/vless"
	"azarakhsh-core/wg"
)

type ClientConfig struct {
	SocksListen string                   `json:"socks_listen"`
	ApiListen   string                   `json:"api_listen"`
	MaxPadding  int                      `json:"max_padding"`
	Endpoints   []carrier.EndpointConfig `json:"endpoints"`
}

// freeLoopbackAddr returns a currently free 127.0.0.1:port.
func freeLoopbackAddr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

func startControlAPI(listenAddr string, rt *router.Engine, extra func(mux *http.ServeMux)) {
	if listenAddr == "" {
		return
	}
	mux := http.NewServeMux()
	rt.RegisterHTTP(mux)
	scanner.RegisterHTTP(mux)
	if extra != nil {
		extra(mux)
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		log.Printf("azarakhsh-router API listening on %s", listenAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("router api stopped: %v", err)
		}
	}()
}

func startGasIfConfigured(cfgPath string) (*gas.SocksServer, error) {
	if cfgPath == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return nil, err
	}
	var cfg gas.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, err
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:10814"
	}
	var ca *gas.CA
	if cfg.CACertPath != "" && cfg.CAKeyPath != "" {
		loaded, err := gas.LoadCA(cfg.CACertPath, cfg.CAKeyPath)
		if err != nil {
			log.Printf("gas mitm ca load warning: %v", err)
		} else {
			ca = loaded
		}
	}
	srv := gas.NewSocksServer(cfg.Listen, gas.NewRelayPool(cfg.Nodes, cfg.TLSFragment), ca)
	if err := srv.Start(); err != nil {
		return nil, err
	}
	log.Printf("azarakhsh-gas socks5 ready: listen=%s nodes=%d mitm=%v", srv.Addr(), len(cfg.Nodes), ca != nil)
	return srv, nil
}

func main() {
	if runDnsttIfRequested() {
		return
	}
	mode := flag.String("mode", "client", "client, server, vless, wg, wg-shim, tgx, dnstunnel, or dns-scan")
	vlessLink := flag.String("vless", "", "vless mode: vless:// share link (tcp/ws/httpupgrade/grpc, tls/reality/none, xtls-rprx-vision)")
	socksAddr := flag.String("socks", "127.0.0.1:10810", "vless/wg/tgx mode: local SOCKS5 listen address")
	apiAddr := flag.String("api", "127.0.0.1:10813", "local HTTP router/telemetry control API listen address (empty disables)")
	cleanIP := flag.String("clean-ip", "", "vless/tgx mode: dial this ip[:port] instead of the link's address")
	frag := flag.Bool("frag", false, "vless/tgx mode: fragment the TLS ClientHello / REALITY")
	vlessPool := flag.String("vless-pool", "", "vless mode: path to JSON pool of proxy entries for leastPing auto-failover")
	xrayMux := flag.Bool("mux", false, "vless mode: enable Xray Mux")
	xrayMuxConc := flag.Int("mux-concurrency", 8, "vless mode: Mux TCP concurrency")
	xrayMuxXudp := flag.Int("mux-xudp", 16, "vless mode: Mux XUDP concurrency")
	xrayMuxUdp443 := flag.String("mux-udp443", "reject", "vless mode: Mux xudpProxyUDP443 (reject/allow/skip)")
	xrayFakeDns := flag.Bool("fakedns", false, "vless mode: enable Xray FakeDNS")
	fragPackets := flag.String("frag-packets", "auto", "vless mode: finalmask fragment packets (auto/tlshello/1-3)")
	fragLength := flag.String("frag-length", "50-100", "vless mode: finalmask fragment length")
	fragInterval := flag.String("frag-interval", "10-20", "vless mode: finalmask fragment delay interval")
	fragMaxSplit := flag.String("frag-maxsplit", "10", "vless mode: finalmask fragment maxSplit")
	xrayLogLevel := flag.String("xray-log", "warning", "vless mode: xray loglevel (debug/info/warning/error/none)")
	pingURL := flag.String("ping-url", "https://www.gstatic.com/generate_204", "vless-ping mode: HTTP 204 test URL")
	wgConf := flag.String("wg-conf", "", "wg mode: path to WireGuard .conf file")
	wgRoam := flag.Duration("wg-roam", 0, "wg mode: UDP source port roaming interval (e.g. 9s)")
	wgObfs := flag.Bool("wg-obfs", true, "wg mode: enable Azarakhsh custom WireGuard obfuscation")
	wgVerbose := flag.Bool("wg-v", false, "wg mode: verbose logging")
	wgStats := flag.Duration("wg-stats", 0, "wg mode: print azx-wg-stat/azx-wg-ev diagnostics every interval (0 = off), e.g. 10s")
	wgWatchdog := flag.Bool("wg-watchdog", true, "wg mode: re-open the UDP source port and re-send the handshake when it is unanswered or the flow stalls")
	wgObfsKey := flag.String("wg-obfs-key", "", "wg-shim mode: shared frame-obfuscation key (or env AZX_OBFS_KEY); must equal ObfsKey in the client's [Peer]")
	shimListen := flag.String("shim-listen", ":443", "wg-shim mode: public UDP address that receives the obfuscated frames")
	shimUpstream := flag.String("shim-upstream", "127.0.0.1:51820", "wg-shim mode: the real WireGuard server's UDP address")
	tgxWorker := flag.String("tgx-worker", "", "tgx mode: Cloudflare Worker base URL (the unified worker with /__tgx/)")
	tgxSecret := flag.String("tgx-secret", "", "tgx mode: Worker secret (X-Tunnel-Auth)")
	tgxAll := flag.Bool("tgx-all", false, "tgx mode: tunnel every TCP stream, not only Telegram (Worker needs ALLOW_ANY_HOST=true)")
	tgxSNI := flag.String("tgx-sni", "", "tgx mode: TLS SNI override (empty = the Worker host)")
	dnsConfig := flag.String("dns-config", "", "dnstunnel mode: path to TOML/JSON config")
	dnsJSON := flag.String("dns-json", "", "dnstunnel mode: raw or base64 JSON config")
	dnsDomains := flag.String("dns-domains", "", "dnstunnel mode: comma-separated tunnel domains")
	dnsKey := flag.String("dns-key", "", "dnstunnel mode: shared encryption key")
	dnsEnc := flag.Int("dns-enc", 1, "dnstunnel mode: encryption method (0=none,1=xor,2=chacha20,3=aes128,4=aes192,5=aes256)")
	dnsResolvers := flag.String("dns-resolvers", "", "dnstunnel/dns-scan mode: comma-separated DNS resolvers (ip[:port])")
	dnsResolversFile := flag.String("dns-resolvers-file", "", "dnstunnel mode: path to resolvers file")
	dnsAdaptive := flag.Bool("dns-adaptive", true, "dnstunnel mode: enable Azarakhsh mobile blackout adaptive profile")
	dnsScan := flag.Bool("dns-scan", true, "dnstunnel mode: pre-scan resolvers before starting tunnel")
	dnsCompress := flag.Int("dns-compress", 0, "dnstunnel mode: compression (0=off,1=zstd,2=lz4,3=zlib)")
	dnsMaxResolvers := flag.Int("dns-max-resolvers", 10, "dnstunnel mode: max active resolvers in pool")
	gasConfig := flag.String("gas-config", "", "tun/gas mode: path to GAS MITM SOCKS5 JSON config")
	cfgPath := flag.String("config", "azarakhsh.json", "path to client JSON config")
	listen := flag.String("listen", ":8443", "server listen address")
	secret := flag.String("secret", "", "server pre-shared secret")
	certFile := flag.String("cert", "", "TLS cert path (optional)")
	keyFile := flag.String("key", "", "TLS key path (optional)")
	gcPercent := flag.Int("gc-percent", 50, "GC target percent (lower = less RAM on Android); ignored if GOGC is set; <=0 keeps the Go default")
	memLimitMB := flag.Int("mem-limit-mb", 64, "soft heap limit in MiB so the GC works harder before Android kills VpnService; ignored if GOMEMLIMIT is set; 0 disables")
	allowPrivate := flag.Bool("allow-private", false, "server: allow tunnelling to private/loopback addresses (default blocked)")
	flag.Parse()

	if os.Getenv("GOGC") == "" && *gcPercent > 0 {
		debug.SetGCPercent(*gcPercent)
	}
	if os.Getenv("GOMEMLIMIT") == "" && *memLimitMB > 0 {
		debug.SetMemoryLimit(int64(*memLimitMB) << 20)
	}

	rt := router.New(*socksAddr)


	if *mode == "dns-scan" {
		var cands []string
		if *dnsResolvers != "" {
			for _, r := range strings.Split(*dnsResolvers, ",") {
				if t := strings.TrimSpace(r); t != "" {
					cands = append(cands, t)
				}
			}
		}
		dom := "google.com"
		if *dnsDomains != "" {
			dom = strings.TrimSpace(strings.Split(*dnsDomains, ",")[0])
		}
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		res := dnstunnel.ScanResolvers(ctx, dom, cands, 1800*time.Millisecond)
		_ = json.NewEncoder(os.Stdout).Encode(res)
		return
	}

	if *mode == "dnstunnel" {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		startControlAPI(*apiAddr, rt, nil)
		var doms, ress []string
		if *dnsDomains != "" {
			for _, d := range strings.Split(*dnsDomains, ",") {
				if t := strings.TrimSpace(d); t != "" {
					doms = append(doms, t)
				}
			}
		}
		if *dnsResolvers != "" {
			for _, r := range strings.Split(*dnsResolvers, ",") {
				if t := strings.TrimSpace(r); t != "" {
					ress = append(ress, t)
				}
			}
		}
		opts := dnstunnel.RunOptions{
			SocksListen:        *socksAddr,
			Domains:            doms,
			EncryptionKey:      *dnsKey,
			EncryptionMethod:   *dnsEnc,
			Resolvers:          ress,
			ResolversFile:      *dnsResolversFile,
			ConfigPath:         *dnsConfig,
			JSONConfig:         *dnsJSON,
			AdaptiveMobile:     *dnsAdaptive,
			ScanBeforeStart:    *dnsScan,
			CompressionType:    *dnsCompress,
			MaxActiveResolvers: *dnsMaxResolvers,
		}
		if err := dnstunnel.Run(ctx, opts); err != nil {
			log.Fatalf("dnstunnel mode: %v", err)
		}
		return
	}

	if *mode == "gas" {
		startControlAPI(*apiAddr, rt, nil)
		if *gasConfig != "" {
			gasSrv, err := startGasIfConfigured(*gasConfig)
			if err != nil {
				log.Fatalf("gas mode: %v", err)
			}
			if gasSrv != nil {
				defer gasSrv.Close()
			}
		}
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		return
	}

	if *mode == "wg-shim" {
		key := *wgObfsKey
		if key == "" {
			key = os.Getenv("AZX_OBFS_KEY")
		}
		if key == "" {
			log.Fatal("wg-shim mode requires -wg-obfs-key or AZX_OBFS_KEY")
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := wg.RunShim(ctx, *shimListen, *shimUpstream, key, *wgVerbose); err != nil {
			log.Fatalf("wg-shim mode: %v", err)
		}
		return
	}

	if *mode == "wg" {
		vless.InstallAndroidResolver()
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		startControlAPI(*apiAddr, rt, wg.RegisterUsageHTTP)
		if err := wg.Run(ctx, *wgConf, *socksAddr, *wgRoam, *wgObfs, *wgVerbose, *wgStats, *wgWatchdog); err != nil {
			log.Fatalf("wg mode: %v", err)
		}
		return
	}

	if *mode == "vless-ping" {
		if os.Getenv("GOGC") == "" && *gcPercent == 100 {
			debug.SetGCPercent(60)
		}
		vless.RunPingBatchWithFragment(os.Stdin, os.Stdout, *pingURL, 8, vless.FragmentConfig{
			Enabled:  *frag,
			Packets:  *fragPackets,
			Length:   *fragLength,
			Interval: *fragInterval,
			MaxSplit: *fragMaxSplit,
		})
		return
	}

	if *mode == "vless" {
		if os.Getenv("GOGC") == "" && *gcPercent == 100 {
			debug.SetGCPercent(60)
		}
		vless.InstallAndroidResolver()
		effectiveSocks := *socksAddr
		if effectiveSocks == "" {
			a, err := freeLoopbackAddr()
			if err != nil {
				log.Fatalf("vless tun socks port: %v", err)
			}
			effectiveSocks = a
		}
		var pool []vless.PoolEntry
		if *vlessPool != "" {
			if rawPool, perr := os.ReadFile(*vlessPool); perr == nil {
				_ = json.Unmarshal(rawPool, &pool)
			}
		}
		if len(pool) == 0 {
			pool = []vless.PoolEntry{{URL: *vlessLink, Clean: *cleanIP}}
		}
		inst, info, err := vless.StartXrayPoolWithRuntime(pool, effectiveSocks, vless.XrayRuntimeOptions{
			Fragment: vless.FragmentConfig{
				Enabled:  *frag,
				Packets:  *fragPackets,
				Length:   *fragLength,
				Interval: *fragInterval,
				MaxSplit: *fragMaxSplit,
			},
			Mux: vless.MuxConfig{
				Enabled:         *xrayMux,
				Concurrency:     *xrayMuxConc,
				XudpConcurrency: *xrayMuxXudp,
				XudpProxyUDP443: *xrayMuxUdp443,
			},
			FakeDNS:  *xrayFakeDns,
			LogLevel: *xrayLogLevel,
		})
		if err != nil {
			log.Fatalf("vless xray start: %v", err)
		}
		defer inst.Close()
		startControlAPI(*apiAddr, rt, nil)
		log.Printf("vless xray(%s) ready: socks=%s proto=%s server=%s:%d net=%s sec=%s frag=%v(%s/%s/%s) mux=%v log=%s",
			info.Version, effectiveSocks, info.Protocol, info.Host, info.Port, info.Network, info.Security,
			*frag, *fragPackets, *fragLength, *fragInterval, *xrayMux, *xrayLogLevel)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		return
	}

	if *mode == "tgx" {
		if *tgxWorker == "" || *tgxSecret == "" {
			log.Fatal("tgx mode requires -tgx-worker and -tgx-secret")
		}
		hc := carrier.NewStealthHTTPClient(*cleanIP, *tgxSNI, *frag, 45*time.Second)
		cl, err := tgx.NewClient(*tgxWorker, *tgxSecret, hc)
		if err != nil {
			log.Fatalf("tgx: %v", err)
		}
		srv := socks.NewTgxServer(*socksAddr, cl, *tgxAll)
		if err := srv.Start(); err != nil {
			log.Fatalf("socks5 start: %v", err)
		}
		defer srv.Close()
		startControlAPI(*apiAddr, rt, nil)
		log.Printf("tgx core ready: socks=%s worker=%s all=%v", *socksAddr, *tgxWorker, *tgxAll)
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		return
	}

	if *mode == "server" {
		if *secret == "" {
			log.Fatal("azarakhsh server requires -secret")
		}
		log.Printf("azarakhsh server listening on %s", *listen)
		log.Fatal(server.ListenAndServe(*listen, *secret, *certFile, *keyFile, *allowPrivate))
		return
	}

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		log.Fatalf("read config: %v", err)
	}
	var cfg ClientConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		log.Fatalf("parse config: %v", err)
	}
	if cfg.SocksListen == "" {
		cfg.SocksListen = "127.0.0.1:10812"
	}
	if cfg.ApiListen == "" {
		cfg.ApiListen = *apiAddr
	}
	if cfg.MaxPadding <= 0 {
		cfg.MaxPadding = 48
	}

	sc, err := carrier.NewSessionClient(cfg.Endpoints, cfg.MaxPadding)
	if err != nil {
		log.Fatalf("session init: %v", err)
	}
	defer sc.Close()

	socksSrv := socks.NewServer(cfg.SocksListen, sc)
	if err := socksSrv.Start(); err != nil {
		log.Fatalf("socks5 start: %v", err)
	}
	defer socksSrv.Close()


	startControlAPI(cfg.ApiListen, rt, func(mux *http.ServeMux) {
		mux.HandleFunc("/stats", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(sc.SnapshotStats())
		})
	})

	log.Printf("azarakhsh-core ready: socks=%s api=%s endpoints=%d",
		cfg.SocksListen, cfg.ApiListen, len(cfg.Endpoints))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}
