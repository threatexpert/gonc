package easyp2p

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	mathrand "math/rand"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/threatexpert/gonc/v2/misc"
	"github.com/threatexpert/gonc/v2/netx"
	"github.com/threatexpert/gonc/v2/secure"
)

const DefaultPunchingShortTTL = 5

var (
	TopicExchange              = "nat-exchange/"
	MQTTBrokerServers []string = []string{
		"tcp://broker.hivemq.com:1883",
		"tcp://broker.emqx.io:1883",
		"tcp://test.mosquitto.org:1883",
		"tcp://guest:guest@mqtt.gonc.cc:1883",
	}

	PunchingShortTTL        int = DefaultPunchingShortTTL
	PunchingRandomPortCount int = 600

	TopicDesc_Signal = "SG"
)

const (
	// CapMultiExitUDPPunch 能力标识，支持并行UDP打洞
	CapMultiExitUDPPunch = "multi-exit-udp-punch"
	// CapUDPBidiPunch 能力标识，支持UDP双向确认打洞（防非对称路由误判）
	CapUDPBidiPunch = "udp-bidi-punch"
	// CapUDPEasyPortShift 能力标识，支持 easy-vs-easy UDP 4秒未通时切换 +100 干净端口逃生
	CapUDPEasyPortShift = "udp-easy-port-shift"
)

// P2PSessionContext 描述一次打洞会话的全局上下文（所有候选共享）
type P2PSessionContext struct {
	tunnelNetwork         *netx.TunnelNetwork
	SharedKey             [32]byte
	MQTTSignal            *MQTTSignalSession
	LocalBindIP           string
	localDevice           string
	autoBypassDevice4     string // 自动绕过虚拟TUN（198.18.0.0/15）时绑定的物理IPv4网卡名
	LocalPublicIPv4Count  int    // 本端公网IPv4出口数量，用于调整打洞策略
	LocalPublicIPv6Count  int
	RemotePublicIPv4Count int
	RemotePublicIPv6Count int
	RelayAvailable        bool
	LocalCaps             []string
	RemoteCaps            []string
}

type P2PAddressInfo struct {
	Network                  string
	LocalLAN                 string
	LocalNAT                 string
	LocalNATType             string
	RemoteLAN                string
	RemoteNAT                string
	RemoteNATType            string
	LANProbeOnly             bool
	RemoteUDP4NATAlternative []string // 对端的其他UDP4 NAT地址（多出口IP并行打洞用）
}

type securePayload struct {
	Nonce string `json:"nonce"`
	Data  string `json:"data"`
}

type UnRetryableError struct {
	Err error
}

func (e UnRetryableError) Error() string {
	return e.Err.Error()
}

func (e UnRetryableError) Unwrap() error {
	return e.Err
}

func WrapUnRetryable(err error) error {
	if err == nil {
		return nil
	}
	return UnRetryableError{Err: err}
}

func IsUnRetryable(err error) bool {
	var target UnRetryableError
	return err != nil && errors.As(err, &target)
}

func p2pLogger(logWriter io.Writer) *log.Logger {
	if logWriter == nil {
		logWriter = io.Discard
	}
	return misc.NewLog(logWriter, "[P2P] ", log.LstdFlags|log.Lmsgprefix)
}

func p2pLogf(logWriter io.Writer, format string, args ...any) {
	p2pLogger(logWriter).Printf(format, args...)
}

func encryptAES(key, plaintext []byte) (*securePayload, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	return &securePayload{
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		Data:  base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

func decryptAES(key []byte, payload *securePayload) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce, err := base64.StdEncoding.DecodeString(payload.Nonce)
	if err != nil {
		return nil, err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(payload.Data)
	if err != nil {
		return nil, err
	}

	return gcm.Open(nil, nonce, ciphertext, nil)
}

func CalculateMD5(input string) string {
	// 计算 MD5 哈希
	hash := md5.Sum([]byte(input))
	// 转换为十六进制字符串
	return hex.EncodeToString(hash[:])
}

func deriveKeyForTopic(salt, uid string) string {
	h := sha256.New()
	h.Write([]byte(salt))
	h.Write([]byte(CalculateMD5(uid)))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func deriveKeyForPayload(uid string, ascii bool) string {
	h := sha256.New()
	h.Write([]byte("gonc-p2p-payload"))
	h.Write([]byte(CalculateMD5(uid)))
	if ascii {
		return hex.EncodeToString(h.Sum(nil))[:8]
	} else {
		return string(h.Sum(nil)[:8])
	}
}

func deriveKey(salt, uid string) [32]byte {
	salt0 := "nc-p2p-tool"
	h := sha256.New()
	h.Write([]byte(salt0))
	h.Write([]byte(salt))
	h.Write([]byte(uid))
	return sha256.Sum256(h.Sum(nil))
}

var (
	EXMODE_mutual   int = 0
	EXMODE_waitOnly int = 1

	exmodePublishOnly int = 2
)

func MQTT_SecureExchangeWithSession[T any](ctx context.Context, signal *MQTTSignalSession, exmode int, sendData any, topicSalt, sessionUid string, timeout time.Duration, messageFilter func(T) (bool, error)) (recvData T, recvIndex int, err error) {
	return mqttSecureExchangeWithPolicy[T](ctx, signal, exmode, sendData, topicSalt, sessionUid, timeout, messageFilter, mqttExchangePolicy{})
}

func mqttSecureExchangeWithPolicy[T any](ctx context.Context, signal *MQTTSignalSession, exmode int, sendData any, topicSalt, sessionUid string, timeout time.Duration, messageFilter func(T) (bool, error), policy mqttExchangePolicy) (recvData T, recvIndex int, err error) {
	var zero T
	if signal == nil {
		return zero, -1, fmt.Errorf("nil MQTT signal session")
	}

	myKey := deriveKey("mqtt-exchange-gonc-v2.2.0", sessionUid)
	infoBytes, _ := json.Marshal(sendData)
	encPayload, _ := encryptAES(myKey[:], infoBytes)
	encPayloadBytes, _ := json.Marshal(encPayload)

	decoder := func(data string) (T, error) {
		var zero T
		var remoteSecurePayload securePayload
		verIncomp := "possible version incompatibility with the peer"
		if err = json.Unmarshal([]byte(data), &remoteSecurePayload); err != nil {
			return zero, fmt.Errorf("failed to unmarshal remote secure payload: %w (%s)", err, verIncomp)
		}
		plain, err := decryptAES(myKey[:], &remoteSecurePayload)
		if err != nil {
			return zero, fmt.Errorf("failed to decrypt remote payload: %w (%s)", err, verIncomp)
		}
		var remotePayload T
		if err = json.Unmarshal(plain, &remotePayload); err != nil {
			return zero, fmt.Errorf("failed to unmarshal remote exchange payload: %w (%s)", err, verIncomp)
		}
		return remotePayload, nil
	}

	msgHandler := func(data string) (bool, error) {
		decodedData, err := decoder(data)
		if err != nil {
			return false, err
		}
		if messageFilter != nil {
			return messageFilter(decodedData)
		}
		return true, nil
	}

	remoteInfoRaw, srvIndex, _, err := signal.exchange(ctx, exmode, string(encPayloadBytes), topicSalt, sessionUid, timeout, msgHandler, mqttNoPreferredBroker, policy)
	if err != nil {
		return zero, srvIndex, err
	}
	remotePayload, err := decoder(remoteInfoRaw)
	return remotePayload, srvIndex, err
}

func mqttSecurePublishWithSession(ctx context.Context, signal *MQTTSignalSession, sendData any, topicSalt, sessionUid string, timeout time.Duration, preferredBrokerIndex int) (int, error) {
	if signal == nil {
		return -1, fmt.Errorf("nil MQTT signal session")
	}
	myKey := deriveKey("mqtt-exchange-gonc-v2.2.0", sessionUid)
	infoBytes, _ := json.Marshal(sendData)
	encPayload, _ := encryptAES(myKey[:], infoBytes)
	encPayloadBytes, _ := json.Marshal(encPayload)

	_, srvIndex, _, err := signal.exchange(ctx, exmodePublishOnly, string(encPayloadBytes), topicSalt, sessionUid, timeout, nil, preferredBrokerIndex)
	return srvIndex, err
}

func topicFromSaltAndSessionUid(topicSalt, sessionUid string) string {
	return TopicExchange + deriveKeyForTopic(topicSalt, sessionUid)
}

// no longer than 23 characters
func MQTT_GenerateClientID(topicDesc, sessionUid string, seed int64) string {
	if seed == 0 {
		seed = secure.MakeSeed()
	}

	clientID_L8 := deriveKeyForTopic("mqtt-topic-gonc-cid", sessionUid)[:8]
	uidNano_L8 := secure.GenerateSeededRandomString(8, seed)

	return fmt.Sprintf("%s-%s-%s", topicDesc[:2], clientID_L8, uidNano_L8)
}

type PunchingAddressInfo struct {
	Network string `json:"network"` // 网络名称, 例如 "tcp", "udp"
	NatType string `json:"nattype"` // NAT 类型
	Lan     string `json:"lan"`     // 局域网地址
	Nat     string `json:"nat"`     // 公网地址
}

type exchangeAddressPayload struct {
	// 地址信息列表
	Addresses []PunchingAddressInfo `json:"addrs"`
	// 公钥的 Base64 编码字符串
	PubKey string `json:"pk"`
	// [新增] 能力列表，用于版本协商（老版本会自动忽略此字段）
	Caps []string `json:"caps,omitempty"`
}

type RelayPacketConn struct {
	net.PacketConn
	FallbackMode bool
}

// hasCap 检查能力列表中是否包含指定能力
func hasCap(caps []string, cap string) bool {
	for _, c := range caps {
		if c == cap {
			return true
		}
	}
	return false
}

type lanProbeCandidate struct {
	info        *P2PAddressInfo
	localOrder  int
	remoteOrder int
}

func buildBaseP2PCandidates(localAddresses, remoteAddresses []PunchingAddressInfo, peerSupportsLANProbe bool) (
	finalResults []*P2PAddressInfo,
	lanProbeCandidates []lanProbeCandidate,
	haveCommonNetwork bool,
) {
	for localOrder, myNetInfo := range localAddresses {
		network := myNetInfo.Network
		myNATType := myNetInfo.NatType
		myLAN := myNetInfo.Lan
		myNAT := myNetInfo.Nat

		for remoteOrder, remoteNetInfo := range remoteAddresses {
			if remoteNetInfo.Network != network {
				continue
			}
			haveCommonNetwork = true
			remoteNATType := remoteNetInfo.NatType
			remoteLAN := remoteNetInfo.Lan
			remoteNAT := remoteNetInfo.Nat

			item := &P2PAddressInfo{
				Network:       network,
				LocalLAN:      myLAN,
				LocalNAT:      myNAT,
				LocalNATType:  myNATType,
				RemoteLAN:     remoteLAN,
				RemoteNAT:     remoteNAT,
				RemoteNATType: remoteNATType,
			}

			if getNATTypePriority(myNATType) == 0 || getNATTypePriority(remoteNATType) == 0 {
				continue
			}

			sameNAT, similarLAN := CompareP2PAddresses(item)

			if myNATType == "symm" && remoteNATType == "symm" {
				if !sameNAT || !similarLAN {
					if peerSupportsLANProbe && strings.HasPrefix(network, "tcp") && bothPrivateLAN(myLAN, remoteLAN) {
						item.LANProbeOnly = true
						lanProbeCandidates = append(lanProbeCandidates, lanProbeCandidate{
							info:        item,
							localOrder:  localOrder,
							remoteOrder: remoteOrder,
						})
					}
					continue
				}
			}

			if strings.HasPrefix(network, "tcp") && (!sameNAT || !similarLAN) {
				if myNATType != "easy" && remoteNATType != "easy" {
					if peerSupportsLANProbe && bothPrivateLAN(myLAN, remoteLAN) {
						item.LANProbeOnly = true
						lanProbeCandidates = append(lanProbeCandidates, lanProbeCandidate{
							info:        item,
							localOrder:  localOrder,
							remoteOrder: remoteOrder,
						})
					}
					continue
				}
			}

			finalResults = append(finalResults, item)
		}
	}
	return finalResults, lanProbeCandidates, haveCommonNetwork
}

func canonicalLANProbeCandidateKey(info *P2PAddressInfo) string {
	localEndpoint := info.LocalNATType + "\x00" + info.LocalLAN + "\x00" + info.LocalNAT
	remoteEndpoint := info.RemoteNATType + "\x00" + info.RemoteLAN + "\x00" + info.RemoteNAT
	if localEndpoint > remoteEndpoint {
		localEndpoint, remoteEndpoint = remoteEndpoint, localEndpoint
	}
	return info.Network + "\x00" + localEndpoint + "\x00" + remoteEndpoint
}

func selectLANProbeCandidate(candidates []lanProbeCandidate, peerSupportsCanonical bool) *P2PAddressInfo {
	if len(candidates) == 0 {
		return nil
	}
	if !peerSupportsCanonical {
		selected := candidates[0]
		for _, candidate := range candidates[1:] {
			if candidate.remoteOrder < selected.remoteOrder ||
				(candidate.remoteOrder == selected.remoteOrder && candidate.localOrder < selected.localOrder) {
				selected = candidate
			}
		}
		return selected.info
	}

	selected := candidates[0].info
	selectedKey := canonicalLANProbeCandidateKey(selected)
	for _, candidate := range candidates[1:] {
		key := canonicalLANProbeCandidateKey(candidate.info)
		if key < selectedKey {
			selected = candidate.info
			selectedKey = key
		}
	}
	return selected
}

func DetectNATAddressInfo(networks []string, bind string, relayConn *RelayPacketConn, logWriter io.Writer) ([]PunchingAddressInfo, []*STUNResult, error) {
	return DetectNATAddressInfoContext(context.Background(), networks, bind, relayConn, logWriter)
}

func DetectNATAddressInfoContext(ctx context.Context, networks []string, bind string, relayConn *RelayPacketConn, logWriter io.Writer) ([]PunchingAddressInfo, []*STUNResult, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}
	Addresses := []PunchingAddressInfo{}
	var allResults, directResults, relayResults []*STUNResult
	var err error

	p2pLogf(logWriter, "    Getting local public IP info via %d STUN servers...\n", len(STUNServers))

	if relayConn == nil || !relayConn.FallbackMode {
		// 单轮 STUN 探测（无 relay 或直接使用 relay）
		if relayConn == nil {
			directResults, err = GetNetworksPublicIPsContext(ctx, networks, bind, 2828*time.Millisecond, nil)
		} else {
			relayResults, err = GetNetworksPublicIPsContext(ctx, networks, bind, 2828*time.Millisecond, relayConn)
		}
		allResults = append(directResults, relayResults...)
		if cause := context.Cause(ctx); cause != nil {
			return nil, allResults, cause
		}
		if err != nil {
			p2pLogf(logWriter, "    Failed to get public IP info: %v\n", err)
		} else {
			p2pLogf(logWriter, "    Received %d STUN responses\n", succeededSTUNResults(allResults))
		}
	} else {
		// Fallback 模式，尝试两轮：先直连STUN获取地址信息，再走 relay获取地址信息
		// 第一轮（直连）
		directResults, _ = GetNetworksPublicIPsContext(ctx, networks, bind, 2828*time.Millisecond, nil)
		if cause := context.Cause(ctx); cause != nil {
			return nil, directResults, cause
		}
		// 第二轮（使用中继）
		relayResults, err = GetNetworksPublicIPsContext(ctx, networks, bind, 2828*time.Millisecond, relayConn)
		// 合并
		allResults = append(directResults, relayResults...)
		if len(allResults) == 0 && err != nil {
			p2pLogf(logWriter, "    Failed to get public IP info: %v\n", err)
		} else {
			p2pLogf(logWriter, "    Received %d STUN responses\n", succeededSTUNResults(allResults))
			err = nil
		}
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, allResults, cause
	}

	if len(allResults) > 0 {
		analyzed := analyzeSTUNResults(directResults)
		for _, item := range analyzed {
			Addresses = append(Addresses, PunchingAddressInfo{
				Network: item.Network,
				NatType: item.NATType,
				Lan:     item.LAN,
				Nat:     item.NAT,
			})
		}
		analyzed = analyzeSTUNResults(relayResults)
		for _, item := range analyzed {
			Addresses = append(Addresses, PunchingAddressInfo{
				Network: item.Network,
				NatType: "relay",
				Lan:     item.LAN,
				Nat:     item.NAT,
			})
		}

		if len(Addresses) > 0 {
			addressesPrint(logWriter, Addresses)
		}
	}

	return Addresses, allResults, err
}

func Do_autoP2PEx(networks []string, sessionUid string, timeout time.Duration, needSharedKey bool, relayConn *RelayPacketConn, logWriter io.Writer) ([]*P2PAddressInfo, *P2PSessionContext, error) {
	return Do_autoP2PEx2(context.Background(), networks, "", sessionUid, timeout, needSharedKey, relayConn, logWriter, nil)
}

func Do_autoP2PEx2(ctx context.Context, networks []string, bind, sessionUid string, timeout time.Duration, needSharedKey bool, relayConn *RelayPacketConn, logWriter io.Writer, signal *MQTTSignalSession) ([]*P2PAddressInfo, *P2PSessionContext, error) {
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}

	myInfoForExchange := exchangeAddressPayload{
		Addresses: []PunchingAddressInfo{},
	}
	var err error
	binding, err := netx.ParseLocalBinding(bind)
	if err != nil {
		return nil, nil, err
	}
	localBindIP := binding.Source()
	if signal == nil {
		signal, err = NewMQTTSignalSession(ctx, MQTT_GenerateClientID(TopicDesc_Signal, sessionUid, 0), localBindIP, logWriter)
		if err != nil {
			return nil, nil, err
		}
		defer signal.Close()
	}

	stopPreparation := signal.prepareP2PTopicsInBackground(ctx, sessionUid)
	defer stopPreparation()
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}

	var initialStunResults []*STUNResult
	myInfoForExchange.Addresses, initialStunResults, _ = DetectNATAddressInfoContext(ctx, networks, bind, relayConn, logWriter)
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}
	var autoBypassDevice4 string
	myInfoForExchange.Addresses, autoBypassDevice4 = maybeBypassVirtualTUN(ctx, networks, bind, relayConn, myInfoForExchange.Addresses, initialStunResults, logWriter)
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}

	// 声明本端支持的特性（能力列表），用于和对端协商打洞策略等。老版本不发送这个字段，默认对方不支持这些能力。
	myInfoForExchange.Caps = []string{
		CapMultiExitUDPPunch, // 多出口并行UDP打洞能力
		CapUDPBidiPunch,      // UDP双向确认打洞能力
		CapUDPEasyPortShift,  // easy-vs-easy UDP 4秒切换 +100 干净端口逃生能力
	}
	if !isLANProbeDisabled() {
		myInfoForExchange.Caps = append(myInfoForExchange.Caps,
			CapLANProbe,          // LAN 直连探测能力
			CapCanonicalLANProbe, // 方向无关的 LANProbeOnly 候选选择
		)
	}

	if os.Getenv("CAP_MEP_DEBUG") == "0" {
		for i, v := range myInfoForExchange.Caps {
			if v == CapMultiExitUDPPunch {
				myInfoForExchange.Caps[i] = "!" + v
				break
			}
		}
	}
	if os.Getenv("CAP_UDP_BIDI_DEBUG") == "0" {
		for i, v := range myInfoForExchange.Caps {
			if v == CapUDPBidiPunch {
				myInfoForExchange.Caps[i] = "!" + v
				break
			}
		}
	}

	var priv *ecdsa.PrivateKey
	if needSharedKey && len(myInfoForExchange.Addresses) > 0 {
		priv, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to generate ECDSA key: %w", err)
		}
		pubBytes := elliptic.Marshal(elliptic.P256(), priv.PublicKey.X, priv.PublicKey.Y)
		myInfoForExchange.PubKey = base64.StdEncoding.EncodeToString(pubBytes)
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, nil, cause
	}

	p2pLogf(logWriter, "    Exchanging address info with peer via %d MQTT servers...\n", len(MQTTBrokerServers))
	var remotePayload exchangeAddressPayload
	var srvIndex int
	remotePayload, srvIndex, err = MQTT_SecureExchangeWithSession[exchangeAddressPayload](
		ctx, signal, EXMODE_mutual, myInfoForExchange, "gonc-exchange-address", sessionUid, timeout, nil)
	if err != nil {
		return nil, nil, err
	}

	if len(myInfoForExchange.Addresses) == 0 || len(remotePayload.Addresses) == 0 {
		return nil, nil, fmt.Errorf("no common usable network types with peer")
	}

	p2pLogf(logWriter, "    Peer address exchanged via %s\n", signal.brokerName(srvIndex))

	addressesPrint(logWriter, remotePayload.Addresses)

	var sharedKey [32]byte
	if needSharedKey {
		if priv == nil || remotePayload.PubKey == "" {
			return nil, nil, fmt.Errorf("missing public key from peer for key exchange")
		}
		remotePubBytes, err := base64.StdEncoding.DecodeString(remotePayload.PubKey)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to decode peer's public key: %w", err)
		}
		x, y := elliptic.Unmarshal(elliptic.P256(), remotePubBytes)
		if x == nil {
			return nil, nil, fmt.Errorf("invalid peer public key")
		}
		sharedX, _ := priv.PublicKey.Curve.ScalarMult(x, y, priv.D.Bytes())
		sharedKey = sha256.Sum256(sharedX.Bytes())
	}

	localSupportsMultiExitUDPPunch := hasCap(myInfoForExchange.Caps, CapMultiExitUDPPunch)
	peerSupportsMultiExitUDPPunch := hasCap(remotePayload.Caps, CapMultiExitUDPPunch)
	localSupportsLANProbe := hasCap(myInfoForExchange.Caps, CapLANProbe)
	peerSupportsLANProbe := localSupportsLANProbe && hasCap(remotePayload.Caps, CapLANProbe)
	peerSupportsCanonicalLANProbe := localSupportsLANProbe && hasCap(remotePayload.Caps, CapCanonicalLANProbe)
	LocalPublicIPv4Count := countUniquePublicIPs(myInfoForExchange.Addresses, "4")
	LocalPublicIPv6Count := countUniquePublicIPs(myInfoForExchange.Addresses, "6")
	RemotePublicIPv4Count := countUniquePublicIPs(remotePayload.Addresses, "4")
	RemotePublicIPv6Count := countUniquePublicIPs(remotePayload.Addresses, "6")
	relayAvailable := countRelayIPv4(myInfoForExchange.Addresses) > 0 || countRelayIPv4(remotePayload.Addresses) > 0

	finalResults, lanProbeCandidates, haveCommonNetwork := buildBaseP2PCandidates(
		myInfoForExchange.Addresses,
		remotePayload.Addresses,
		peerSupportsLANProbe,
	)
	if selected := selectLANProbeCandidate(lanProbeCandidates, peerSupportsCanonicalLANProbe); selected != nil {
		finalResults = append(finalResults, selected)
	}
	if len(finalResults) == 0 {
		if !haveCommonNetwork {
			return nil, nil, fmt.Errorf("no common usable network types with peer")
		} else {
			return nil, nil, fmt.Errorf("no usable NAT types with peer")
		}
	}

	// 为UDP条目填充 RemoteUDP4NATAlternative（对端的其他NAT地址）
	remoteUDP4NATs := make(map[string]struct{})
	for _, info := range finalResults {
		if info.Network == "udp4" && !info.LANProbeOnly && info.LocalNATType != "relay" && info.RemoteNATType != "relay" {
			remoteUDP4NATs[info.RemoteNAT] = struct{}{}
		}
	}
	for _, info := range finalResults {
		if info.Network == "udp4" && !info.LANProbeOnly && info.LocalNATType != "relay" && info.RemoteNATType != "relay" {
			for addr := range remoteUDP4NATs {
				if addr != info.RemoteNAT {
					info.RemoteUDP4NATAlternative = append(info.RemoteUDP4NATAlternative, addr)
				}
			}
		}
	}

	// 多出口UDP打洞模式：双方都支持且任一端有多个IPv4出口时，过滤掉tcp4候选
	if localSupportsMultiExitUDPPunch && peerSupportsMultiExitUDPPunch {
		bothHaveIPv6 := LocalPublicIPv6Count > 0 && RemotePublicIPv6Count > 0
		eitherHasMultiIPv4 := LocalPublicIPv4Count > 1 || RemotePublicIPv4Count > 1
		if !bothHaveIPv6 && eitherHasMultiIPv4 {
			hasValidUDP4 := false
			for _, info := range finalResults {
				if info.Network == "udp4" && !info.LANProbeOnly && info.LocalNATType != "relay" && info.RemoteNATType != "relay" {
					hasValidUDP4 = true
					break
				}
			}
			if hasValidUDP4 {
				filtered := finalResults[:0]
				for _, info := range finalResults {
					if info.Network != "tcp4" || info.LANProbeOnly {
						filtered = append(filtered, info)
					}
				}
				finalResults = filtered
			}
		}
	}

	explicitIP, _, _ := net.SplitHostPort(binding.Endpoint)
	sessCtx := &P2PSessionContext{
		SharedKey:             sharedKey,
		MQTTSignal:            signal,
		LocalBindIP:           explicitIP,
		localDevice:           binding.Device,
		autoBypassDevice4:     autoBypassDevice4,
		tunnelNetwork:         netx.TunnelNetworkFrom(ctx),
		LocalPublicIPv4Count:  LocalPublicIPv4Count,
		LocalPublicIPv6Count:  LocalPublicIPv6Count,
		RemotePublicIPv4Count: RemotePublicIPv4Count,
		RemotePublicIPv6Count: RemotePublicIPv6Count,
		RelayAvailable:        relayAvailable,
		LocalCaps:             myInfoForExchange.Caps,
		RemoteCaps:            remotePayload.Caps,
	}
	return SortP2PAddressInfos(finalResults), sessCtx, nil
}

func Do_autoP2P(network string, sessionUid string, stunServers, brokerServers []string, timeout time.Duration, needSharedKey bool, logWriter io.Writer) (*P2PAddressInfo, *P2PSessionContext, error) {
	p2pInfos, sessCtx, err := Do_autoP2PEx([]string{network}, sessionUid, timeout, needSharedKey, nil, logWriter)
	if err != nil {
		return nil, nil, err
	}

	return p2pInfos[0], sessCtx, nil
}

func addressesPrint(logWriter io.Writer, Addresses []PunchingAddressInfo) {
	for _, info := range Addresses {
		net := info.Network
		nattype := info.NatType
		lan := info.Lan
		nat := info.Nat
		if lan == nat {
			p2pLogf(logWriter, "      %-5s: %s (%s)\n", net, nat, nattype)
		} else {
			p2pLogf(logWriter, "      %-5s: LAN=%s | NAT=%s (%s)\n", net, lan, nat, nattype)
		}
	}
}

// 提取 IP（去掉端口）
func extractIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		// 不是 host:port 格式，尝试直接返回原始字符串
		if ip := net.ParseIP(addr); ip != nil {
			return addr
		}
		return ""
	}
	return host
}

func IsPeerSameLAN(conn net.Conn) bool {
	localIP, _, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		return false
	}
	remoteIP, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return false
	}
	return IsSameLAN(localIP, remoteIP)
}

func IsSameLAN(ip1, ip2 string) bool {
	parsed1 := net.ParseIP(ip1)
	parsed2 := net.ParseIP(ip2)
	if parsed1 == nil || parsed2 == nil {
		return false
	}

	// 检查是否都是环回地址
	if parsed1.IsLoopback() && parsed2.IsLoopback() {
		return true
	}

	// IPv4 私有地址判断
	if parsed1.To4() != nil && parsed2.To4() != nil {
		if parsed1.IsPrivate() && parsed2.IsPrivate() {
			switch {
			case parsed1[12] == 10 && parsed2[12] == 10:
				return true // 10.0.0.0/8
			case parsed1[12] == 172 && parsed2[12] == 172 &&
				parsed1[13] >= 16 && parsed1[13] <= 31 &&
				parsed2[13] >= 16 && parsed2[13] <= 31:
				return parsed1[12] == parsed2[12] && parsed1[13] == parsed2[13]
			case parsed1[12] == 192 && parsed1[13] == 168 &&
				parsed2[12] == 192 && parsed2[13] == 168:
				return parsed1[12] == parsed2[12] && parsed1[13] == parsed2[13]
			}
		}
		parts1 := strings.Split(ip1, ".")
		parts2 := strings.Split(ip2, ".")
		if len(parts1) == 4 && len(parts2) == 4 {
			return parts1[0] == parts2[0] && parts1[1] == parts2[1] && parts1[2] == parts2[2]
		}
		return false
	}

	// IPv6 私有地址判断 (ULA, fc00::/7)
	if parsed1.IsPrivate() && parsed2.IsPrivate() {
		// 简单判断前 64 位是否相同（通常 IPv6 LAN 使用相同前缀）
		for i := 0; i < 8; i++ {
			if parsed1[i] != parsed2[i] {
				return false
			}
		}
		return true
	}
	return false
}

func CompareP2PAddresses(info *P2PAddressInfo) (sameNATIP bool, similarLAN bool) {
	natIP1 := extractIP(info.LocalNAT)
	natIP2 := extractIP(info.RemoteNAT)
	sameNATIP = (natIP1 != "" && natIP2 != "" && natIP1 == natIP2)
	if !sameNATIP {
		// LAN MODE
		sameNATIP = IsSameLAN(natIP1, natIP2)
	}

	lanIP1 := extractIP(info.LocalLAN)
	lanIP2 := extractIP(info.RemoteLAN)
	similarLAN = IsSameLAN(lanIP1, lanIP2)
	return
}

func IsIPv6(addr string) bool {
	ipStr, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(ipStr)
	return ip != nil && ip.To4() == nil
}

func SelectRole(p2pInfo *P2PAddressInfo, sessCtx *P2PSessionContext) bool {
	role := os.Getenv("ROLE_DEBUG")
	if role == "C" || role == "S" {
		return role == "C"
	}

	//easy  -  easy		go Compare
	//easy  -  hard		S - C
	//easy  -  symm		S - C

	//hard  -  easy		C - S
	//hard  -  hard		go Compare
	//hard  -  symm		C - S

	//symm  -  easy		C - S
	//symm  -  hard		S - C

	//relay和哪个NAT类型都不需要讲究谁先主动打，反正relay有公网ip，且假设不应该有防火墙
	//其他包括relay的	go Compare

	//return true means C, false means S

	if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "hard" {
		return false
	} else if p2pInfo.LocalNATType == "hard" && p2pInfo.RemoteNATType == "easy" {
		return true
	} else if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "symm" {
		return false
	} else if p2pInfo.LocalNATType == "symm" && p2pInfo.RemoteNATType == "easy" {
		return true
	} else if p2pInfo.LocalNATType == "hard" && p2pInfo.RemoteNATType == "symm" {
		return true
	} else if p2pInfo.LocalNATType == "symm" && p2pInfo.RemoteNATType == "hard" {
		return false
	} else {
		return strings.Compare(CalculateMD5(p2pInfo.LocalLAN+p2pInfo.LocalNAT), CalculateMD5(p2pInfo.RemoteLAN+p2pInfo.RemoteNAT)) <= 0
	}
}

func p2pInfoPrint(logWriter io.Writer, p2pInfo *P2PAddressInfo) {
	p2pLogf(logWriter, "  - %-14s: %s\n", "Network", p2pInfo.Network)
	if p2pInfo.LocalLAN == p2pInfo.LocalNAT {
		p2pLogf(logWriter, "  - %-14s: %s (NAT-%s)\n", "Local Address", p2pInfo.LocalLAN, p2pInfo.LocalNATType)
	} else {
		p2pLogf(logWriter, "  - %-14s: %s (LAN) / %s (NAT-%s)\n", "Local Address", p2pInfo.LocalLAN, p2pInfo.LocalNAT, p2pInfo.LocalNATType)
	}
	if p2pInfo.RemoteLAN == p2pInfo.RemoteNAT {
		p2pLogf(logWriter, "  - %-14s: %s (NAT-%s)\n", "Remote Address", p2pInfo.RemoteLAN, p2pInfo.RemoteNATType)
	} else {
		p2pLogf(logWriter, "  - %-14s: %s (LAN) / %s (NAT-%s)\n", "Remote Address", p2pInfo.RemoteLAN, p2pInfo.RemoteNAT, p2pInfo.RemoteNATType)
	}
}

// 统计不含 relay 的独立公网出口 IP 数量
func countUniquePublicIPs(infos []PunchingAddressInfo, ver string) int {
	uniqueIPs := make(map[string]struct{})

	for _, info := range infos {
		if !strings.HasSuffix(info.Network, ver) {
			continue
		}
		if info.NatType == "relay" {
			continue
		}
		host, _, err := net.SplitHostPort(info.Nat)
		if err != nil {
			host = info.Nat
		}
		uniqueIPs[host] = struct{}{}
	}

	return len(uniqueIPs)
}

func countRelayIPv4(infos []PunchingAddressInfo) int {
	uniqueIPs := make(map[string]struct{})

	for _, info := range infos {
		if !strings.HasSuffix(info.Network, "4") {
			continue
		}
		if info.NatType != "relay" {
			continue
		}
		host, _, err := net.SplitHostPort(info.Nat)
		if err != nil {
			host = info.Nat
		}
		uniqueIPs[host] = struct{}{}
	}

	return len(uniqueIPs)
}

type P2PConnInfo struct {
	Conns        []net.Conn
	SharedKey    [32]byte
	IsClient     bool
	RelayUsed    bool
	RelayMode    bool
	NetworksUsed []string
	PeerAddress  string
}

// EasyP2PMPOptions configures optional dependencies and behavior for
// Easy_P2P_MPWithOptions. Its zero value is valid.
type EasyP2PMPOptions struct {
	Bind             string
	MultipathEnabled bool

	// RelayConn is an optional caller-provided relay transport. It may back a
	// returned connection or be closed during traversal cleanup, so callers must
	// not assume it remains open after this call.
	RelayConn *RelayPacketConn
	// LogWriter receives diagnostics. Nil is normalized to io.Discard.
	LogWriter io.Writer
	// Signal is caller-owned when non-nil. A nil value makes this API create
	// and close an internal signaling session.
	Signal *MQTTSignalSession
	// OnAddressExchangeDone runs after address exchange succeeds and before
	// traversal attempts begin.
	OnAddressExchangeDone func()
}

func (options EasyP2PMPOptions) normalized() EasyP2PMPOptions {
	if options.LogWriter == nil {
		options.LogWriter = io.Discard
	}
	return options
}

func Easy_P2P(network, sessionUid string, relayConn *RelayPacketConn, logWriter io.Writer) (*P2PConnInfo, error) {
	connInfo, err := Easy_P2P_MP(context.Background(), network, "", sessionUid, false, relayConn, logWriter, nil)
	if err != nil {
		return nil, err
	}
	return connInfo, nil
}

func Easy_P2P_MP(ctx context.Context, network, bind, sessionUid string, multipathEnabled bool, relayConn *RelayPacketConn, logWriter io.Writer, signal *MQTTSignalSession) (*P2PConnInfo, error) {
	return Easy_P2P_MPWithOptions(ctx, network, sessionUid, EasyP2PMPOptions{
		Bind:             bind,
		MultipathEnabled: multipathEnabled,
		RelayConn:        relayConn,
		LogWriter:        logWriter,
		Signal:           signal,
	})
}

func Easy_P2P_MPWithOptions(ctx context.Context, network, sessionUid string, options EasyP2PMPOptions) (*P2PConnInfo, error) {
	options = options.normalized()
	bind := options.Bind
	multipathEnabled := options.MultipathEnabled
	relayConn := options.RelayConn
	logWriter := options.LogWriter
	signal := options.Signal

	// --- 1. Determine the ordered list of network protocols to attempt ---
	networksToTryStun, err := NetworksForStun(network)
	if err != nil {
		return nil, err
	}

	p2pLogf(logWriter, "=== Checking NAT reachability ===\n")

	if signal == nil {
		binding, err := netx.ParseLocalBinding(bind)
		if err != nil {
			return nil, err
		}
		localBindIP := binding.Source()
		signal, err = NewMQTTSignalSession(ctx, MQTT_GenerateClientID(TopicDesc_Signal, sessionUid, 0), localBindIP, logWriter)
		if err != nil {
			return nil, fmt.Errorf("failed to prepare MQTT signal session: %w", err)
		}
		defer signal.Close()
	}

	// --- 2. Get address information for all required networks in one go ---
	p2pInfos, sessCtx, err := Do_autoP2PEx2(ctx, networksToTryStun, bind, sessionUid, 25*time.Second, true, relayConn, logWriter, signal)
	if err != nil {
		// If we can't even get the address info, we can't proceed.
		return nil, fmt.Errorf("failed to exchange address info: %w", err)
	}
	if options.OnAddressExchangeDone != nil {
		options.OnAddressExchangeDone()
	}
	if cause := context.Cause(ctx); cause != nil {
		return nil, cause
	}
	// Do_autoP2PEx返回的p2pInfos是优先考虑建立TCP来排序的。
	var p2pInfo *P2PAddressInfo
	var round int
	var CorS []bool = []bool{false, true, false}
	var role int = 0 // 0: unknown, 1: client, 2: server
	var mconn []net.Conn
	var relayMode bool
	var relayModeAttempted int
	var networksUsed []string
	var maxRounds = 5

	for _, p2pInfo = range p2pInfos {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if sessCtx.RelayAvailable && relayModeAttempted == 0 && round+1 >= maxRounds {
			// 在最后一轮前至少尝试一次 relay 模式，如果还没有尝试过，并且后续的候选里有 relay 的话
			if p2pInfo.LocalNATType != "relay" && p2pInfo.RemoteNATType != "relay" {
				continue
			}
		}

		if p2pInfo.LocalNATType == "relay" || p2pInfo.RemoteNATType == "relay" {
			relayModeAttempted += 1
		}

		if strings.HasPrefix(p2pInfo.Network, "tcp") {
			round += 1
			conn, isRoleClient, err2 := Auto_P2P_TCP_NAT_Traversal(ctx, p2pInfo.Network, sessionUid, p2pInfo, sessCtx, round, logWriter)
			if err2 == nil {
				mconn = append(mconn, conn)
				if role == 0 {
					if isRoleClient {
						role = 1
					} else {
						role = 2
					}
				}
				networksUsed = append(networksUsed, p2pInfo.Network)
				if !multipathEnabled {
					break
				}
				continue
			}
			err = err2
		} else {
			round += 1
			conn, isRoleClient, _relayMode, err2 := Auto_P2P_UDP_NAT_Traversal(ctx, p2pInfo.Network, sessionUid, p2pInfo, sessCtx, round, relayConn, logWriter)
			if err2 == nil {
				mconn = append(mconn, conn)
				if role == 0 {
					if isRoleClient {
						role = 1
					} else {
						role = 2
					}
				}
				if !relayMode {
					relayMode = _relayMode
				}
				networksUsed = append(networksUsed, p2pInfo.Network)
				if !multipathEnabled {
					break
				}
				continue
			}
			err = err2
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		p2pLogf(logWriter, "ERROR: %v\n", err)
		if IsUnRetryable(err) || round >= maxRounds {
			break
		}
		if err := netx.WaitContext(ctx, time.Second); err != nil {
			return nil, err
		}
	}

	if len(mconn) > 0 {
		connInfo := &P2PConnInfo{
			Conns:        mconn,
			SharedKey:    sessCtx.SharedKey,
			IsClient:     CorS[role],
			RelayMode:    relayMode,
			RelayUsed:    relayConn != nil && p2pInfo != nil && p2pInfo.LocalNATType == "relay",
			NetworksUsed: networksUsed,
			PeerAddress:  mconn[0].RemoteAddr().String(),
		}
		return connInfo, nil
	}

	return nil, fmt.Errorf("direct P2P connection failed")
}

func generateRandomPorts(count int) []int {
	const (
		minPort = 1024
		maxPort = 65535
	)
	var seed int64
	err := binary.Read(rand.Reader, binary.BigEndian, &seed)
	if err != nil {
		// 回退到时间种子
		seed = time.Now().UnixNano()
	}
	r := mathrand.New(mathrand.NewSource(seed))
	ports := make([]int, count)
	used := make(map[int]struct{}, count) // 哈希去重

	for i := 0; i < count; {
		port := minPort + r.Intn(maxPort-minPort)
		if _, exists := used[port]; !exists {
			used[port] = struct{}{}
			ports[i] = port
			i++
		}
	}

	return ports
}

func Auto_P2P_UDP_NAT_Traversal(ctx context.Context, network, sessionUid string, p2pInfo *P2PAddressInfo, sessCtx *P2PSessionContext, round int, relayConn *RelayPacketConn, logWriter io.Writer) (net.Conn, bool, bool, error) {
	var isClient bool
	var count = 10
	var err error
	const (
		RPP_TIMEOUT = 7
	)
	punchPayload := []byte(deriveKeyForPayload(sessionUid, true))

	p2pLogf(logWriter, "=== Trying P2P Connection ===\n")

	isClient = SelectRole(p2pInfo, sessCtx)

	// 选择最佳目标地址（内网优先）
	sameNAT, similarLAN := CompareP2PAddresses(p2pInfo)
	remoteAddr := p2pInfo.RemoteNAT // 默认公网
	routeReason := "different network"
	inSameLAN := false
	if sameNAT && similarLAN {
		remoteAddr = p2pInfo.RemoteLAN // 同内网
		routeReason = "same LAN"
		inSameLAN = true
	}
	// [新增] UDP LAN probe：非同LAN判定时，如果是第一轮且双方都有私有LAN地址，也尝试向对端LAN地址发包
	udpLANProbeAddr := ""
	if !inSameLAN && shouldTryLANProbe(inSameLAN, round, p2pInfo) {
		udpLANProbeAddr = p2pInfo.RemoteLAN
	}

	ttl := 64
	randomSrcPort := false
	randomDstPort := false
	if !inSameLAN {
		if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType != "easy" {
			randomDstPort = true
		} else if p2pInfo.LocalNATType != "easy" && p2pInfo.RemoteNATType == "easy" {
			randomSrcPort = true
		} else if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "easy" {
			//
		} else {
			if isClient {
				randomDstPort = true
			} else {
				randomSrcPort = true
			}
		}
	}
	if isClient {
		//只有先发包的，适合用小ttl值。
		ttl = PunchingShortTTL
		//多出口IP的环境，可能网络稍微复杂，nat的位置可能在更远的跳数
		if ttl == DefaultPunchingShortTTL && strings.HasSuffix(p2pInfo.Network, "4") && sessCtx.LocalPublicIPv4Count > 1 {
			ttl = 10
		}
	}
	easyBaseTTL := udpPreOpenBaseTTL(ttl, PunchingShortTTL, isClient)
	if !inSameLAN && (p2pInfo.LocalNATType != "easy" || p2pInfo.RemoteNATType != "easy") {
		count = 4 + RPP_TIMEOUT*2
	} else {
		count = 8
	}

	localAddr, err := net.ResolveUDPAddr(network, p2pInfo.LocalLAN)
	if err != nil {
		return nil, false, false, fmt.Errorf("failed to resolve local address: %v", err)
	}
	remoteUDPAddr, err := net.ResolveUDPAddr(network, remoteAddr)
	if err != nil {
		return nil, false, false, fmt.Errorf("failed to resolve remote address: %v", err)
	}

	type AddrPair struct {
		Local  *net.UDPAddr
		Remote *net.UDPAddr
		Tag    string
	}
	gotHoleCh := make(chan AddrPair, 1)
	recvChan := make(chan bool)
	errChan := make(chan error, 1)

	var uconn net.PacketConn
	var isSharedUDPConn, relayMode bool
	if relayConn != nil && p2pInfo.LocalNATType == "relay" {
		//本端用了relay的conn对象
		uconn = relayConn
		isSharedUDPConn = true
	} else {
		uconn, err = sessCtx.listenUDP(network, localAddr)
		if err != nil {
			return nil, false, false, fmt.Errorf("error binding UDP address: %v", err)
		}
	}

	if p2pInfo.LocalNATType == "relay" || p2pInfo.RemoteNATType == "relay" {
		//任意一端有relay，ttl还原正常值，也不采用生日悖论打洞
		relayMode = true
		ttl = 64
		randomSrcPort = false
		randomDstPort = false
	}

	buconn := netx.NewBoundUDPConn(uconn, "", isSharedUDPConn)
	buconn.SetRebuildListener(sessCtx.listenUDP)
	buconn.SetSupportRebuild(true)
	var pickOnce sync.Once
	var forceRebind bool
	var buconnWriteMu sync.Mutex

	bidiPunch := !relayMode && sessCtx != nil &&
		hasCap(sessCtx.LocalCaps, CapUDPBidiPunch) &&
		hasCap(sessCtx.RemoteCaps, CapUDPBidiPunch)
	isEasyEasyWAN := !inSameLAN && !relayMode && p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "easy"
	easyPortShiftEnabled := canUseEasyUDPPortShift(p2pInfo, sessCtx, inSameLAN, relayMode, isSharedUDPConn)
	if easyPortShiftEnabled && count < 10 {
		// Give the t=4s shifted port a full 2s pre-open (t=4..5s) plus 4s of full-TTL attempts (t=6..9s).
		count = 10
	}
	pingPayload, pongPayload, ackPayload := makeUDPPunchPackets(punchPayload, bidiPunch)

	writeBuconnWithTTL := func(payload []byte, dst net.Addr, pktTTL int) error {
		buconnWriteMu.Lock()
		defer buconnWriteMu.Unlock()
		curConn := buconn.CurrentConn()
		if curConn == nil {
			return net.ErrClosed
		}
		if err := netx.SetUDPTTL(curConn, pktTTL); err != nil && pktTTL < 64 {
			return err
		}
		_, err := curConn.WriteTo(payload, dst)
		return err
	}

	netx.SetUDPTTL(uconn, ttl)

	//端口监听准备好了，开始P2P

	if round > 0 {
		err = Mqtt_P2P_Round_Sync(ctx, sessionUid, sessCtx, isClient, round, 25*time.Second, logWriter)
		if err != nil {
			if !isSharedUDPConn {
				_ = uconn.Close()
			}
			return nil, false, relayMode, WrapUnRetryable(fmt.Errorf("failed to sync P2P round: %w", err))
		}
	}

	// 打印详细连接信息
	p2pInfoPrint(logWriter, p2pInfo)
	p2pLogf(logWriter, "  - %-14s: %s (reason: %s)\n", "Best Route", remoteAddr, routeReason)
	if isClient {
		p2pLogf(logWriter, "  - %-14s: sending PING every 1s (start immediately)\n", "Client Mode")
	} else if !inSameLAN && !relayMode && easyBaseTTL < 64 {
		p2pLogf(logWriter, "  - %-14s: sending PING every 1s (short TTL pre-open, full TTL after 2s)\n", "Server Mode")
	} else {
		p2pLogf(logWriter, "  - %-14s: sending PING every 1s (start after 2s)\n", "Server Mode")
	}
	if udpLANProbeAddr != "" {
		p2pLogf(logWriter, "  - %-14s: enabled (target: %s)\n", "LAN Probe", udpLANProbeAddr)
	}
	p2pLogf(logWriter, "  - %-14s: %ds\n", "Timeout", count)

	ctxRound, cancel := context.WithTimeout(ctx, time.Duration(count)*time.Second)
	ctxStopPunching, stopPunching := context.WithCancel(ctxRound)
	defer cancel()
	defer stopPunching()
	punchStats := &udpPunchStats{}
	sourceReceivers := &udpPunchReceiverPool{}
	var sourceReaders sync.WaitGroup
	writerDone := make(chan struct{})
	stopSourceCleanup := context.AfterFunc(ctxRound, sourceReceivers.close)
	defer func() {
		cancel()
		stopPunching()
		sourceReceivers.close()
		<-writerDone
		sourceReaders.Wait()
		stopSourceCleanup()
	}()

	// 读协程：收包，类似TCP三次握手等待TCP SYN+ACK
	go func() {
		receiver := newUDPPunchReceiver(punchStats, nil)
		defer receiver.finish()
		buf := make([]byte, 1024)
		var replyMu sync.Mutex
		var replyStopped bool
		var replyTimers []*time.Timer
		lastReplyAt := make(map[string]time.Time)
		defer func() {
			replyMu.Lock()
			replyStopped = true
			for _, t := range replyTimers {
				t.Stop()
			}
			replyTimers = nil
			replyMu.Unlock()
		}()
		replyOnBuconn := func(fromAddrStr string, replyPayload []byte) {
			fromUDPAddr, err := net.ResolveUDPAddr(network, fromAddrStr)
			if err != nil {
				return
			}
			now := time.Now()
			replyMu.Lock()
			if replyStopped {
				replyMu.Unlock()
				return
			}
			firstForAddr := lastReplyAt[fromAddrStr].IsZero()
			if !firstForAddr && now.Sub(lastReplyAt[fromAddrStr]) < 100*time.Millisecond {
				replyMu.Unlock()
				return
			}
			lastReplyAt[fromAddrStr] = now
			replyMu.Unlock()

			_ = writeBuconnWithTTL(replyPayload, fromUDPAddr, 64)

			if firstForAddr {
				replyMu.Lock()
				if !replyStopped {
					t := time.AfterFunc(150*time.Millisecond, func() {
						replyMu.Lock()
						stopped := replyStopped
						replyMu.Unlock()
						if stopped || ctxStopPunching.Err() != nil {
							return
						}
						_ = writeBuconnWithTTL(replyPayload, fromUDPAddr, 64)
					})
					replyTimers = append(replyTimers, t)
				}
				replyMu.Unlock()
			}
		}

		for {
			n, err := readUDPPunchPacket(ctxRound, receiver, buconn.Read, buf)
			if err != nil {
				if ctxRound.Err() != nil || ctxStopPunching.Err() != nil {
					return
				}
				select {
				case errChan <- err:
				default:
				}
				return
			}

			fromAddrStr := buconn.GetLastPacketRemoteAddr()
			kind := classifyUDPPunchPacket(buf[:n], punchPayload, bidiPunch)
			punchStats.noteRecv(kind)

			switch kind {
			case udpPunchPacketLegacy:
				stopPunching()
				pickOnce.Do(func() {
					buconn.SetRemoteAddr(fromAddrStr)
					buconnWriteMu.Lock()
					_ = netx.SetUDPTTL(buconn.CurrentConn(), 64)
					_, _ = buconn.Write(punchPayload) //类似TCP三次握手收到SYN+ACK后，发送个ACK
					buconnWriteMu.Unlock()
					if err := netx.WaitContext(ctxRound, 250*time.Millisecond); err != nil {
						return
					}
					buconnWriteMu.Lock()
					_, _ = buconn.Write(punchPayload)
					buconnWriteMu.Unlock()
					select {
					case recvChan <- true:
					case <-ctxRound.Done():
					}
				})
				return

			case udpPunchPacketPing:
				// 单向收包不退出打洞，避免非对称路由（如代理进、直连出）误判成功。
				if isClient {
					replyOnBuconn(fromAddrStr, pongPayload)
				} else {
					replyOnBuconn(fromAddrStr, pingPayload)
				}

			case udpPunchPacketPong:
				// Server 为唯一仲裁者：收到对端 PONG 表示双向打通，先锁定并重绑新 socket，再发 ACK。
				if isClient {
					continue
				}
				stopPunching()
				pickOnce.Do(func() {
					buconn.SetRemoteAddr(fromAddrStr)
					buconnWriteMu.Lock()
					_ = netx.SetUDPTTL(buconn.CurrentConn(), 64)
					buconnWriteMu.Unlock()
					select {
					case recvChan <- true:
					case <-ctxRound.Done():
					}
				})
				return

			case udpPunchPacketAck:
				// Client 收到 Server 的 ACK 后才锁定链路，保证双方选定同一条对称路径。
				if !isClient {
					continue
				}
				stopPunching()
				pickOnce.Do(func() {
					buconn.SetRemoteAddr(fromAddrStr)
					buconnWriteMu.Lock()
					_ = netx.SetUDPTTL(buconn.CurrentConn(), 64)
					buconnWriteMu.Unlock()
					select {
					case recvChan <- true:
					case <-ctxRound.Done():
					}
				})
				return
			}
		}
	}()

	// 写协程：按角色发包，类似TCP三次握手发送 SYN
	go func() {
		defer close(writerDone)
		// 用于收集换源端口时建立的临时连接，以便写协程退出时统一销毁
		var pingConns []*net.UDPConn
		defer func() {
			for _, c := range pingConns {
				if c != nil {
					c.Close()
				}
			}
		}()
		// 定义公共的PING发送函数
		sendPing := func(i int) bool {
			if os.Getenv("BIPA_DEBUG") == "1" {
				//only test birthday paradox
				return true
			}

			buconnWriteMu.Lock()
			curConn := buconn.CurrentConn()
			if ttlErr := netx.SetUDPTTL(curConn, ttl); ttlErr != nil && ttl < 64 {
				// Never send a short-TTL pre-open packet at full TTL when the OS rejects the hop-limit option.
				buconnWriteMu.Unlock()
				return true
			}
			_, sendErr := curConn.WriteTo(pingPayload, remoteUDPAddr)
			buconnWriteMu.Unlock()
			punchStats.noteSend(sendErr)
			if err := sendErr; err != nil {
				if errors.Is(err, os.ErrPermission) {
					if _, ok := curConn.(*net.UDPConn); ok {
						//ErrPermission可能是对方先发过来打洞包被macos防火墙拦住了，现在防火墙限制这个udp socket主动向对端这个地址发包了。
						var uconnR net.PacketConn
						p2pLogf(logWriter, "UDP sendto permission denied; try rebinding...\n")
						buconnWriteMu.Lock()
						uconnR, err = buconn.Rebuild() //尝试关闭socket，重新创建，并立刻主动发包打通防火墙
						buconnWriteMu.Unlock()
						if err != nil {
							//无法重建socket，标志forceRebind，后续用dial+reuseport，本地地址用全零的方式重建
							stopPunching()
							pickOnce.Do(func() {
								forceRebind = true
								buconn.SetRemoteAddr(remoteUDPAddr.String())
								select {
								case recvChan <- true:
								case <-ctxRound.Done():
								}
							})
							return true
						} else {
							buconnWriteMu.Lock()
							curConn = uconnR
							_ = netx.SetUDPTTL(curConn, ttl)
							_, err = curConn.WriteTo(pingPayload, remoteUDPAddr)
							buconnWriteMu.Unlock()
							punchStats.noteSend(err)
							if err == nil {
								//重建socket且发送成功了
								goto SentPingOK
							}
						}
					}
				}
				select {
				case errChan <- err:
				default:
				}
				return false
			}
		SentPingOK:
			// [新增] 同时向对端的其他NAT地址发包（多出口IP场景）
			for _, altAddr := range p2pInfo.RemoteUDP4NATAlternative {
				altUDPAddr, err := net.ResolveUDPAddr(network, altAddr)
				if err == nil {
					err = writeBuconnWithTTL(pingPayload, altUDPAddr, ttl)
				}
				punchStats.noteSend(err)
			}
			// [新增] UDP LAN probe：向对端LAN地址也发一个包探测内网直连
			if udpLANProbeAddr != "" {
				lanUDPAddr, err := net.ResolveUDPAddr(network, udpLANProbeAddr)
				if err == nil {
					err = writeBuconnWithTTL(pingPayload, lanUDPAddr, ttl)
				}
				punchStats.noteSend(err)
			}
			addrCount := 1 + len(p2pInfo.RemoteUDP4NATAlternative)
			if udpLANProbeAddr != "" {
				addrCount++
			}
			p2pLogf(logWriter, "  ↑ Sent PING(TTL=%d) to %d IP (%d)\n", ttl, addrCount, i+1)
			return true
		}

		usedDstPorts := make(map[string]map[int]struct{})
		recordUsedDstPort := func(addr string) {
			ip, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port <= 0 {
				return
			}
			if usedDstPorts[ip] == nil {
				usedDstPorts[ip] = make(map[int]struct{})
			}
			usedDstPorts[ip][port] = struct{}{}
		}
		recordUsedDstPort(remoteAddr)
		for _, altAddr := range p2pInfo.RemoteUDP4NATAlternative {
			recordUsedDstPort(altAddr)
		}

		sendRDPPing := func() bool {
			remoteNatIP, _, _ := net.SplitHostPort(remoteAddr)
			// [新增] 收集所有远端IP（包括alternatives）
			remoteNatIPs := []string{remoteNatIP}
			for _, altAddr := range p2pInfo.RemoteUDP4NATAlternative {
				altIP, _, err := net.SplitHostPort(altAddr)
				if err == nil {
					remoteNatIPs = append(remoteNatIPs, altIP)
				}
			}
			select {
			case <-ctxStopPunching.Done():
				return false
			case <-ctxRound.Done():
				return false
			default:
				if randomDstPort {
					perIP := PunchingRandomPortCount
					if len(remoteNatIPs) > 1 {
						perIP = max(PunchingRandomPortCount/len(remoteNatIPs), min(PunchingRandomPortCount, 400))
					}
					randDstPorts := make([][]int, len(remoteNatIPs))
					for idx, rIP := range remoteNatIPs {
						if usedDstPorts[rIP] == nil {
							usedDstPorts[rIP] = make(map[int]struct{})
						}
						randDstPorts[idx] = generateUniqueRandomPorts(perIP, usedDstPorts[rIP])
					}
					totalSent := perIP * len(remoteNatIPs)
					p2pLogf(logWriter, "  ↑ Sending Random Dst Ports hole-punching packets to %d IP. TTL=%d; total=%d\n", len(remoteNatIPs), ttl, totalSent)
					burstSent := 0
					for i := 0; i < perIP; i++ {
						if ctxStopPunching.Err() != nil {
							break
						}
						for idx, rIP := range remoteNatIPs {
							addrStr := net.JoinHostPort(rIP, strconv.Itoa(randDstPorts[idx][i]))
							peerAddr, err := net.ResolveUDPAddr(network, addrStr)
							if err == nil {
								err = writeBuconnWithTTL(pingPayload, peerAddr, ttl)
							}
							punchStats.noteSend(err)
							burstSent++
							if !paceUDPPunchBurst(ctxStopPunching, burstSent) {
								return true
							}
						}
					}
				}
			}
			return true
		}
		startSourceReader := func(c *net.UDPConn, receiver *udpPunchReceiver, cWriteMu *sync.Mutex, tag string) {
			if cWriteMu == nil {
				cWriteMu = &sync.Mutex{}
			}
			sourceReaders.Add(1)
			go func(c *net.UDPConn, receiver *udpPunchReceiver, cWriteMu *sync.Mutex) {
				defer sourceReaders.Done()
				var replyTimers []*time.Timer
				lastReplyAt := make(map[string]time.Time)
				var replyStopped bool
				stopReplies := func() {
					cWriteMu.Lock()
					replyStopped = true
					for _, t := range replyTimers {
						t.Stop()
					}
					replyTimers = nil
					cWriteMu.Unlock()
				}
				defer func() {
					stopReplies()
					receiver.finish()
				}()

				// 读取响应
				buf := make([]byte, 32)
				for {
					var raddr *net.UDPAddr
					n, err := readUDPPunchPacket(ctxRound, receiver, func(buf []byte) (int, error) {
						n, addr, err := c.ReadFromUDP(buf)
						raddr = addr
						return n, err
					}, buf)
					if err != nil {
						return // 超时或读取错误
					}

					kind := classifyUDPPunchPacket(buf[:n], punchPayload, bidiPunch)
					punchStats.noteRecv(kind)

					switch kind {
					case udpPunchPacketLegacy:
						if !sourceReceivers.selectReceiver(ctxStopPunching, receiver, stopPunching) {
							return
						}
						// 避免回复多个成功打出的洞
						// 只有第一个成功的协程会执行后续操作
						pickOnce.Do(func() {
							// 标记成功并发送确认包
							cWriteMu.Lock()
							netx.SetUDPTTL(c, 64)
							_, _ = c.WriteToUDP(punchPayload, raddr)
							cWriteMu.Unlock()
							if err := netx.WaitContext(ctxRound, 250*time.Millisecond); err != nil {
								return
							}
							cWriteMu.Lock()
							_, _ = c.WriteToUDP(punchPayload, raddr)
							cWriteMu.Unlock()

							// 获取本地地址并传递结果
							laddr := c.LocalAddr().(*net.UDPAddr)
							receiver.finish() // Close before the selected port is rebound.
							select {
							case gotHoleCh <- AddrPair{Local: laddr, Remote: raddr, Tag: tag}:
							default:
							}
						})
						return

					case udpPunchPacketPing:
						replyPayload := pongPayload
						if !isClient {
							replyPayload = pingPayload
						}
						raddrKey := raddr.String()
						now := time.Now()
						cWriteMu.Lock()
						last := lastReplyAt[raddrKey]
						if !replyStopped && (last.IsZero() || now.Sub(last) >= 100*time.Millisecond) {
							firstReply := last.IsZero()
							lastReplyAt[raddrKey] = now
							_ = netx.SetUDPTTL(c, 64)
							_, _ = c.WriteToUDP(replyPayload, raddr)
							if firstReply {
								dst := &net.UDPAddr{IP: append(net.IP(nil), raddr.IP...), Port: raddr.Port, Zone: raddr.Zone}
								t := time.AfterFunc(150*time.Millisecond, func() {
									cWriteMu.Lock()
									defer cWriteMu.Unlock()
									if replyStopped || ctxStopPunching.Err() != nil || !receiver.active.Load() {
										return
									}
									_ = netx.SetUDPTTL(c, 64)
									_, _ = c.WriteToUDP(replyPayload, dst)
								})
								replyTimers = append(replyTimers, t)
							}
						}
						cWriteMu.Unlock()

					case udpPunchPacketPong:
						if isClient {
							continue
						}
						if !sourceReceivers.selectReceiver(ctxStopPunching, receiver, stopPunching) {
							return
						}
						pickOnce.Do(func() {
							stopReplies()
							laddr := c.LocalAddr().(*net.UDPAddr)
							receiver.finish() // Close before the selected port is rebound.
							select {
							case gotHoleCh <- AddrPair{Local: laddr, Remote: raddr, Tag: tag}:
							default:
							}
						})
						return

					case udpPunchPacketAck:
						if !isClient {
							continue
						}
						if !sourceReceivers.selectReceiver(ctxStopPunching, receiver, stopPunching) {
							return
						}
						pickOnce.Do(func() {
							stopReplies()
							laddr := c.LocalAddr().(*net.UDPAddr)
							receiver.finish() // Close before the selected port is rebound.
							select {
							case gotHoleCh <- AddrPair{Local: laddr, Remote: raddr, Tag: tag}:
							default:
							}
						})
						return
					}
				}
			}(c, receiver, cWriteMu)
		}

		var (
			easyShiftInit     bool
			easyShiftConn     *net.UDPConn
			easyShiftReceiver *udpPunchReceiver
			easyShiftWriteMu  sync.Mutex
			easyShiftRemotes  []*net.UDPAddr
		)
		sendEasyShiftPing := func(step int) {
			if !easyPortShiftEnabled || os.Getenv("BIPA_DEBUG") == "1" {
				return
			}
			if !easyShiftInit {
				easyShiftInit = true
				shiftLocalPort := incPort(localAddr.Port, 100)
				shiftRemotePort := incPort(remoteUDPAddr.Port, 100)
				shiftLocalAddr := &net.UDPAddr{IP: append(net.IP(nil), localAddr.IP...), Port: shiftLocalPort, Zone: localAddr.Zone}
				primaryShiftRemote := &net.UDPAddr{IP: append(net.IP(nil), remoteUDPAddr.IP...), Port: shiftRemotePort, Zone: remoteUDPAddr.Zone}
				easyShiftRemotes = []*net.UDPAddr{primaryShiftRemote}
				for _, altAddr := range p2pInfo.RemoteUDP4NATAlternative {
					if altUA, err := net.ResolveUDPAddr(network, altAddr); err == nil && altUA.Port == remoteUDPAddr.Port {
						easyShiftRemotes = append(easyShiftRemotes, &net.UDPAddr{IP: append(net.IP(nil), altUA.IP...), Port: shiftRemotePort, Zone: altUA.Zone})
					}
				}
				var conn *net.UDPConn
				receiver, err := sourceReceivers.add(ctxStopPunching, func() (*udpPunchReceiver, error) {
					var err error
					conn, err = sessCtx.listenUDP(network, shiftLocalAddr)
					if err != nil {
						return nil, err
					}
					return newUDPPunchReceiver(punchStats, func() { conn.Close() }), nil
				})
				if err != nil {
					if ctxStopPunching.Err() == nil {
						punchStats.noteBindError(err)
					}
					return
				}
				easyShiftConn = conn
				easyShiftReceiver = receiver
				p2pLogf(logWriter, "  ↑ Trying shifted easy-vs-easy port %d -> %s\n", shiftLocalPort, primaryShiftRemote.String())
				startSourceReader(easyShiftConn, easyShiftReceiver, &easyShiftWriteMu, "port-shift")
			}
			if easyShiftConn == nil || easyShiftReceiver == nil || !easyShiftReceiver.active.Load() {
				return
			}
			shiftTTL := udpEasyShiftTTL(easyBaseTTL, step, isClient)
			if shiftTTL == 0 {
				return // 不发短 TTL 的服务端：保持监听，等到全 TTL 阶段再发
			}
			easyShiftWriteMu.Lock()
			if !easyShiftReceiver.active.Load() {
				easyShiftWriteMu.Unlock()
				return
			}
			if ttlErr := netx.SetUDPTTL(easyShiftConn, shiftTTL); ttlErr != nil && shiftTTL < 64 {
				easyShiftWriteMu.Unlock()
				return
			}
			sentOK := 0
			for _, dst := range easyShiftRemotes {
				_, sendErr := easyShiftConn.WriteToUDP(pingPayload, dst)
				punchStats.noteSend(sendErr)
				if sendErr == nil {
					sentOK++
				}
			}
			easyShiftWriteMu.Unlock()
			if sentOK > 0 {
				p2pLogf(logWriter, "  ↑ Sent shifted PING(TTL=%d) to %d IP (%d)\n", shiftTTL, len(easyShiftRemotes), step-3)
			}
		}

		sendRSPPing := func(timeout time.Duration) bool {
			ctxRSP, cancel := context.WithTimeout(ctxRound, timeout)
			defer cancel()

			totalSent := PunchingRandomPortCount * (1 + len(p2pInfo.RemoteUDP4NATAlternative))
			p2pLogf(logWriter, "  ↑ Sending Random Src Ports hole-punching packets to %d IP. TTL=%d; total=%d\n", 1+len(p2pInfo.RemoteUDP4NATAlternative), ttl, totalSent)

			randSrcPorts := generateRandomPorts(PunchingRandomPortCount + 50)

			// [新增] 收集所有远端地址（包括alternatives）
			allRemoteUDPAddrs := []*net.UDPAddr{remoteUDPAddr}
			for _, altAddr := range p2pInfo.RemoteUDP4NATAlternative {
				altUA, err := net.ResolveUDPAddr(network, altAddr)
				if err == nil {
					allRemoteUDPAddrs = append(allRemoteUDPAddrs, altUA)
				}
			}

			bound := 0
			for _, port := range randSrcPorts {
				if ctxStopPunching.Err() != nil || bound >= PunchingRandomPortCount {
					break
				}
				var conn *net.UDPConn
				receiver, err := sourceReceivers.add(ctxStopPunching, func() (*udpPunchReceiver, error) {
					var err error
					conn, err = sessCtx.listenUDP(network, &net.UDPAddr{IP: localAddr.IP, Port: port, Zone: localAddr.Zone})
					if err != nil {
						return nil, err
					}
					return newUDPPunchReceiver(punchStats, func() { conn.Close() }), nil
				})
				if err != nil {
					if ctxStopPunching.Err() != nil {
						break
					}
					punchStats.noteBindError(err)
					continue
				}
				bound++
				netx.SetUDPTTL(conn, ttl)
				// Send punch packet to all remote addresses
				sent := false
				for _, ra := range allRemoteUDPAddrs {
					_, err := conn.WriteToUDP(pingPayload, ra)
					punchStats.noteSend(err)
					if err == nil {
						sent = true
					}
				}
				if !sent {
					receiver.finish()
					continue
				}
				startSourceReader(conn, receiver, nil, "RSP")
				if !paceUDPPunchBurst(ctxStopPunching, bound) {
					break
				}
			}

			// Keep the batch cadence, but let earlier receivers live for the round.
			select {
			case <-ctxStopPunching.Done():
				return true
			case <-ctxRSP.Done():
			case <-ctxRound.Done():
			case <-time.After(timeout + 500*time.Millisecond): // 兜底超时
			}
			return false
		}

		sendPingOnNewPort := func(i int) bool {
			freshAddr := &net.UDPAddr{IP: localAddr.IP, Port: 0, Zone: localAddr.Zone}
			newConn, err := sessCtx.listenUDP(network, freshAddr)
			if err == nil {
				// 存入切片，以便协程退出时集中清理
				pingConns = append(pingConns, newConn)
				netx.SetUDPTTL(newConn, ttl)

				// 向远端主地址发包
				newConn.WriteToUDP(pingPayload, remoteUDPAddr)

				p2pLogf(logWriter, "  ↑ Sent PING to relay using new fresh src port: %s (%d)\n", newConn.LocalAddr(), i+1)

				// 开启监听，独立运行，不阻塞当前的循环
				go func(c *net.UDPConn) {
					buf := make([]byte, 32)
					// 设置超时退出机制（参考发送策略设置了5秒的等待时间）
					_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))

					for {
						n, raddr, err := c.ReadFromUDP(buf)
						if err != nil {
							return // 读超时或者被 defer 强行 Close 会退出协程
						}
						if !bytes.Equal(buf[:n], punchPayload) {
							continue
						}

						pickOnce.Do(func() {
							netx.SetUDPTTL(c, 64)
							_, _ = c.WriteToUDP(punchPayload, raddr)
							if err := netx.WaitContext(ctxRound, 250*time.Millisecond); err != nil {
								return
							}
							_, _ = c.WriteToUDP(punchPayload, raddr)

							laddr := c.LocalAddr().(*net.UDPAddr)
							c.Close() // 提前关闭，方便主流程复用绑定该本地端口
							select {
							case gotHoleCh <- AddrPair{Local: laddr, Remote: raddr}:
							default:
							}
						})
						return
					}
				}(newConn)
				return true
			}
			return false
		}

		if p2pInfo.LocalNATType == "relay" && p2pInfo.RemoteNATType != "relay" && relayConn != nil {
			// 这里面让relayConn发包，是为了打通系统防火墙，使得relay发进来的包能进来。
			go func() {
				for {
					select {
					case <-ctxStopPunching.Done():
						return
					case <-ctxRound.Done():
						return
					default:
					}

					testUDPAddr, _ := net.ResolveUDPAddr("udp4", "127.0.0.1:65535")
					_, err := relayConn.WriteTo([]byte("\n"), testUDPAddr)
					if err != nil {
						return
					}
					if err := netx.WaitContext(ctxStopPunching, 2*time.Second); err != nil {
						return
					}
				}
			}()

			// relay是在公网，可直接接收punchPayload，不主动给对方NAT发包（避免触发对方NAT防火墙规则）
			p2pLogf(logWriter, "  Receiving punch packets from relay server...\n")
			return
		}

		if isClient || isEasyEasyWAN {
			// 客户端立即发 ping；公网 easy-vs-easy 的服务端也从 t=0s 开始发短 TTL 预开本端防火墙，t=2s 再切 TTL=64
			// （-punch-short-ttl >= 64 的服务端在循环内前 2 步不发包，等同原来的 2 秒等待）
		} else if !inSameLAN && !relayMode && easyBaseTTL < 64 {
			// 非 easy 公网服务端在前 2 秒等待期内同步发 2 包短 TTL（3 -> baseTTL）预开本端主端口防火墙，
			// 保持 t=2s 进入 TTL=64、t=5s 进入 RDP/RSP 的原有节奏不变。
			for preStep := 0; preStep < 2; preStep++ {
				ttl = udpEasyEasyPreOpenTTL(easyBaseTTL, preStep, false)
				if !sendPing(preStep) {
					return
				}
				if err := netx.WaitContext(ctxStopPunching, time.Second); err != nil {
					return
				}
			}
			ttl = 64
		} else {
			// 服务端：2秒后发 ping
			if err := netx.WaitContext(ctxStopPunching, 2*time.Second); err != nil {
				return
			}
		}
		for i := 0; i < count; i++ {
			if i > 0 {
				if err := netx.WaitContext(ctxStopPunching, time.Second); err != nil {
					return
				}
			}
			select {
			case <-ctxStopPunching.Done():
				return
			case <-ctxRound.Done():
				return
			default:
				if isEasyEasyWAN {
					ttl = udpEasyEasyPreOpenTTL(easyBaseTTL, i, isClient)
					if ttl > 0 {
						sendPing(i)
					}
					if i >= 4 {
						sendEasyShiftPing(i)
					}
				} else if i < 3 {
					//前面几次用普通方式打洞；公网客户端首包用 TTL=min(baseTTL,3) 与服务端对称预开洞，后续恢复 baseTTL
					if isClient && !inSameLAN && !relayMode && i == 0 && ttl < 64 {
						savedTTL := ttl
						ttl = min(ttl, 3)
						sendPing(i)
						ttl = savedTTL
					} else {
						sendPing(i)
					}
				} else {
					if isClient {
						if ttl < 64 {
							ttl = min(ttl+2, 64)
						}
					}
					if randomSrcPort {
						sendRSPPing(RPP_TIMEOUT * time.Second)
					} else if randomDstPort {
						batchStart := time.Now()
						sendRDPPing()
						//大批量发的话，多等等，等回复，如果有回复立刻终止，否则持续大量，即使这批打洞成功，却被下批打爆NAT的映射表
						//扣除本批微节拍发包耗时，避免累积延迟把第 4 批挤出 18s 超时窗口
						if wait := udpRDPBatchWait(time.Duration(RPP_TIMEOUT/2)*time.Second, time.Since(batchStart)); wait > 0 {
							if err := netx.WaitContext(ctxStopPunching, wait); err != nil {
								return
							}
						}
					} else if p2pInfo.LocalNATType != "relay" && p2pInfo.RemoteNATType == "relay" {
						// relay模式下，前几个sendPing失败了，尝试换源端口
						sendPingOnNewPort(i)
					} else {
						sendPing(i)
					}
				}

			}
		}
	}()

	// finishPunch sends the closing handshake packet from the rebuilt socket.
	// Rebinding first keeps the peer's first data out of the closing punch socket.
	finishPunch := func(conn net.Conn, forced bool) net.Conn {
		if !bidiPunch {
			//这个新的socket立刻主动发包打通本机防火墙
			_, _ = conn.Write(punchPayload)
			return conn
		}
		if isClient && !forced {
			// The server is already committed; this ACK only stops its repeats.
			_, _ = conn.Write(ackPayload)
			return newPunchedUDPConn(conn, punchPayload, nil)
		}
		repeat := ackPayload
		if isClient {
			// Client fell back to forceRebind before completing PONG->ACK;
			// send PONG so Server (which waits for PONG and ignores ACK) commits.
			repeat = pongPayload
		}
		punched := newPunchedUDPConn(conn, punchPayload, repeat)
		_ = netx.WaitContext(ctxRound, udpPunchRebindGrace)
		return punched
	}

	// 等待结果
	var errFin error
	var uconnBrandnew net.Conn
	select {
	case addrPair := <-gotHoleCh:
		if ctxErr := ctx.Err(); ctxErr != nil {
			errFin = ctxErr
			buconn.Close()
			break
		}
		tag := addrPair.Tag
		if tag == "" {
			tag = "RSP"
		}
		if relayMode {
			p2pLogf(logWriter, "UDP relay connection established (%s)!\n", tag)
		} else {
			p2pLogf(logWriter, "P2P(UDP) connection established (%s)!\n", tag)
		}
		stopPunching()
		buconn.Close()
		<-writerDone
		if isSharedUDPConn {
			uconnBrandnew, err = newConnFromPacketConn(buconn.CurrentConn(), addrPair.Remote.String())
		} else {
			uconnBrandnew, err = createUDPConnFromAddr(ctx, addrPair.Local, addrPair.Remote, false, sessCtx, logWriter)
		}
		if err != nil {
			errFin = fmt.Errorf("error binding UDP address: %v", err)
		} else {
			uconnBrandnew = finishPunch(uconnBrandnew, false)
		}
	case <-recvChan:
		if ctxErr := ctx.Err(); ctxErr != nil {
			errFin = ctxErr
			buconn.Close()
			break
		}
		if relayMode {
			p2pLogf(logWriter, "UDP relay connection established!\n")
		} else {
			p2pLogf(logWriter, "P2P(UDP) connection established!\n")
		}
		laddr := buconn.LocalAddr()
		raddr := buconn.RemoteAddr()
		stopPunching()
		buconn.Close()
		<-writerDone
		if isSharedUDPConn {
			uconnBrandnew, err = newConnFromPacketConn(buconn.CurrentConn(), raddr.String())
		} else {
			uconnBrandnew, err = createUDPConnFromAddr(ctx, laddr, raddr, forceRebind, sessCtx, logWriter)
		}
		if err != nil {
			errFin = fmt.Errorf("error binding UDP address: %v", err)
		} else {
			uconnBrandnew = finishPunch(uconnBrandnew, forceRebind)
		}
	case errFin = <-errChan:
		buconn.Close()
	case <-ctxRound.Done():
		if ctxErr := ctx.Err(); ctxErr != nil {
			errFin = ctxErr
		} else {
			errFin = fmt.Errorf("timeout (%ds)", count)
		}
		buconn.Close()
	}
	cancel()
	stopPunching()
	if ctxErr := ctx.Err(); ctxErr != nil {
		if uconnBrandnew != nil {
			_ = uconnBrandnew.Close()
			uconnBrandnew = nil
		}
		errFin = ctxErr
	}
	if errFin != nil {
		return nil, false, relayMode, fmt.Errorf("P2P UDP hole punching failed: %w; %s", errFin, punchStats.summary())
	}
	return uconnBrandnew, isClient, relayMode, nil
}

func newConnFromPacketConn(uconn net.PacketConn, raddr string) (*netx.ConnFromPacketConn, error) {
	//uconn如果已经是ConnFromPacketConn，修改配置后复用，不再嵌套
	if rpconn, ok := uconn.(*RelayPacketConn); ok {
		if conn, ok := rpconn.PacketConn.(*netx.ConnFromPacketConn); ok {
			err := conn.Config(false, raddr)
			if err != nil {
				return nil, err
			}
			return conn, nil
		}
	}

	return netx.NewConnFromPacketConn(uconn, false, raddr)
}

var udpRebindRetryDelays = []time.Duration{
	20 * time.Millisecond,
	40 * time.Millisecond,
	60 * time.Millisecond,
	80 * time.Millisecond,
	100 * time.Millisecond,
}

func CreateUDPConnFromAddr(laddr, raddr net.Addr, forcelyBind bool) (net.Conn, error) {
	return createUDPConnFromAddr(context.Background(), laddr, raddr, forcelyBind, nil, nil)
}

func createUDPConnFromAddr(ctx context.Context, laddr, raddr net.Addr, forcelyBind bool, session *P2PSessionContext, logWriter io.Writer) (net.Conn, error) {
	return createUDPConnFromAddrWithDial(ctx, laddr, raddr, forcelyBind, session, logWriter, dialUDPConnFromAddr)
}

func createUDPConnFromAddrWithDial(
	ctx context.Context,
	laddr, raddr net.Addr,
	forcelyBind bool,
	session *P2PSessionContext,
	logWriter io.Writer,
	dial func(la, ra *net.UDPAddr, forcelyBind, reuseAddr bool, session *P2PSessionContext) (net.Conn, error),
) (net.Conn, error) {
	// 类型断言：必须是 *net.UDPAddr
	la, ok1 := laddr.(*net.UDPAddr)
	ra, ok2 := raddr.(*net.UDPAddr)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("both laddr and raddr must be *net.UDPAddr, got %T and %T", laddr, raddr)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	conn, err := dial(la, ra, forcelyBind, false, session)
	if err == nil || !netx.IsAddrInUseError(err) {
		return conn, err
	}

	// Windows 等平台关闭打洞 UDP socket 后，立即重绑同一本地 IP:Port 可能短暂遇到 WSAEADDRINUSE/EADDRINUSE。
	var waited time.Duration
	for attempt, delay := range udpRebindRetryDelays {
		if waitErr := netx.WaitContext(ctx, delay); waitErr != nil {
			return nil, err
		}
		waited += delay
		conn, err = dial(la, ra, forcelyBind, false, session)
		if err == nil {
			p2pLogf(logWriter, "  UDP rebind %s->%s succeeded after %d retry(s) (%v)\n", la, ra, attempt+1, waited)
			return conn, nil
		}
		if !netx.IsAddrInUseError(err) {
			return nil, err
		}
	}

	if !forcelyBind {
		reuseConn, reuseErr := dial(la, ra, false, true, session)
		if reuseErr == nil {
			p2pLogf(logWriter, "  UDP rebind %s->%s succeeded via SO_REUSEADDR fallback after %d retries (%v)\n", la, ra, len(udpRebindRetryDelays), waited)
			return reuseConn, nil
		}
		p2pLogf(logWriter, "  UDP rebind %s->%s SO_REUSEADDR fallback failed: %v (previous: %v)\n", la, ra, reuseErr, err)
		return nil, fmt.Errorf("%w; SO_REUSEADDR fallback failed: %w", err, reuseErr)
	}
	return nil, err
}

func dialUDPConnFromAddr(la, ra *net.UDPAddr, forcelyBind, reuseAddr bool, session *P2PSessionContext) (net.Conn, error) {
	dialNet := "udp"
	if ra != nil && ra.IP != nil {
		if ra.IP.To4() != nil {
			dialNet = "udp4"
		} else {
			dialNet = "udp6"
		}
	}
	if (session != nil && session.tunnelNetwork != nil) || session.bindsLocalInterfaceFor(la) {
		local := la
		var previous func(string, string, syscall.RawConn) error
		if forcelyBind {
			local = &net.UDPAddr{Port: la.Port}
			previous = netx.ControlUDP
		} else if reuseAddr {
			previous = netx.ControlUDP
		}
		d := net.Dialer{LocalAddr: local, Control: session.localControl(la, previous)}
		return d.Dial(dialNet, ra.String())
	}

	if forcelyBind {
		//不能用laddr带IP的去Dial，因为可能地址被占用了，这里不指定IP
		localAddr, _ := net.ResolveUDPAddr("udp", net.JoinHostPort("", fmt.Sprintf("%d", la.Port)))
		d := &net.Dialer{
			LocalAddr: localAddr,
			Control:   netx.ControlUDP,
		}
		return d.Dial("udp", ra.String())
	}

	if reuseAddr {
		d := &net.Dialer{
			LocalAddr: la,
			Control:   netx.ControlUDP,
		}
		conn, err := d.Dial("udp", ra.String())
		if err != nil {
			return nil, fmt.Errorf("DialUDP failed: %w", err)
		}
		return conn, nil
	}

	// 使用 net.DialUDP 绑定本地地址并连接远程地址
	conn, err := net.DialUDP("udp", la, ra)
	if err != nil {
		return nil, fmt.Errorf("DialUDP failed: %w", err)
	}
	return conn, nil
}

func Mqtt_P2P_Round_Sync(ctx context.Context, sessionUid string, sessCtx *P2PSessionContext, isClient bool, round int, timeout time.Duration, logWriter io.Writer) error {
	var msgSend string
	var msgNeed string
	if isClient {
		msgSend = fmt.Sprintf("C%d", round)
		msgNeed = fmt.Sprintf("S%d", round)
	} else {
		msgSend = fmt.Sprintf("S%d", round)
		msgNeed = fmt.Sprintf("C%d", round)
	}
	filter := func(msg string) (bool, error) {
		return msg == msgNeed, nil
	}

	p2pLogf(logWriter, "    Exchanging sync message for P2P round %d ...\n", round)
	if sessCtx == nil || sessCtx.MQTTSignal == nil {
		return fmt.Errorf("missing MQTT signal session")
	}
	msgRecv, _, err := MQTT_SecureExchangeWithSession(
		ctx, sessCtx.MQTTSignal, EXMODE_mutual, msgSend, "gonc-exchange-sync", sessionUid, timeout, filter)
	if err != nil {
		return fmt.Errorf("failed to exchange sync message: %v", err)
	}

	if string(msgRecv) != msgNeed {
		return fmt.Errorf("expected message '%s', but got '%s'", msgNeed, msgRecv)
	}
	return nil
}

func tcpActiveDialDelay(isClient, inSameLAN, lanProbeOnly bool) time.Duration {
	if isClient || inSameLAN || lanProbeOnly {
		return 0
	}
	return 2 * time.Second
}

// tcpRSPBurstDelay is how long Active (hard/symm, RSP) waits after its initial
// single-port probe before launching the concurrent RSP burst. It must be
// strictly greater than Passive's 2s activeDialDelay so Passive (easy, RDP)
// opens its shifted (+100) port and RDP NAT mappings before RSP SYNs arrive.
const tcpRSPBurstDelay = 2800 * time.Millisecond

func tcpRSPBurstWait(activeDialDelay time.Duration) time.Duration {
	if activeDialDelay >= tcpRSPBurstDelay {
		return 0
	}
	return tcpRSPBurstDelay - activeDialDelay
}

const tcpUnsynchronizedSameLANRetryInterval = 250 * time.Millisecond

const tcpTraversalErrorGracePeriod = time.Second

func reportTraversalError(ctx context.Context, errCh chan<- error, err error, grace time.Duration) {
	if err == nil {
		return
	}
	if grace > 0 {
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
	select {
	case errCh <- err:
	case <-ctx.Done():
	}
}

type tcpPunchAckSelector struct {
	mu       sync.Mutex
	selected bool
}

func (s *tcpPunchAckSelector) trySelect(confirm func() error) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.selected {
		return false, nil
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			return false, err
		}
	}
	s.selected = true
	return true, nil
}

func tcpPunchAckWriteError(written, expected int, writeErr error) error {
	if written == expected {
		return nil
	}
	if writeErr != nil {
		return writeErr
	}
	return io.ErrShortWrite
}

func tcpValidateThenHandshake(validate, handshake func() error) error {
	if err := validate(); err != nil {
		return err
	}
	return handshake()
}

func tcpTraversalTimeout(round int, inSameLAN, lanProbeOnly bool) time.Duration {
	if lanProbeOnly {
		return 5 * time.Second
	}
	if round == 0 && inSameLAN {
		return 8 * time.Second
	}
	return 25 * time.Second
}

func Auto_P2P_TCP_NAT_Traversal(ctx context.Context, network, sessionUid string, p2pInfo *P2PAddressInfo, sessCtx *P2PSessionContext, round int, logWriter io.Writer) (net.Conn, bool, error) {
	var isClient bool
	var err error
	const (
		MaxWorkers = 800 // 控制并发量，避免过多文件描述符
	)

	p2pLogf(logWriter, "=== Trying P2P Connection ===\n")
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}

	isClient = SelectRole(p2pInfo, sessCtx)

	// Choose best target address (prioritize LAN)
	sameNAT, similarLAN := CompareP2PAddresses(p2pInfo)
	remoteAddr := p2pInfo.RemoteNAT
	routeReason := "different network"
	inSameLAN := false
	if sameNAT && similarLAN {
		remoteAddr = p2pInfo.RemoteLAN // same LAN
		routeReason = "same LAN"
		inSameLAN = true
	}

	// [新增] 判断是否启用 LAN 直连探测
	lanProbeEnabled := shouldTryLANProbe(inSameLAN, round, p2pInfo) || p2pInfo.LANProbeOnly
	activeDialDelay := tcpActiveDialDelay(isClient, inSameLAN, p2pInfo.LANProbeOnly)
	unsynchronizedSameLAN := round == 0 && inSameLAN

	randomSrcPort := false
	randomDstPort := false
	if !inSameLAN {
		if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType != "easy" {
			randomDstPort = true
		} else if p2pInfo.LocalNATType != "easy" && p2pInfo.RemoteNATType == "easy" {
			randomSrcPort = true
		} else if p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "easy" {
			//
		} else {
			if isClient {
				randomDstPort = true
			} else {
				randomSrcPort = true
			}
		}
	}

	// Resolve addresses
	localAddr, err := net.ResolveTCPAddr(network, p2pInfo.LocalLAN)
	if err != nil {
		return nil, false, fmt.Errorf("failed to resolve local address: %v", err)
	}
	origLocalPort := localAddr.Port
	localNatAddr, err := net.ResolveTCPAddr(network, p2pInfo.LocalNAT)
	if err != nil {
		return nil, false, fmt.Errorf("failed to resolve local address: %v", err)
	}

	remoteLANAddr, err := net.ResolveTCPAddr(network, p2pInfo.RemoteLAN)
	if err != nil {
		return nil, false, fmt.Errorf("failed to resolve remote address: %v", err)
	}
	remoteIP, remotePortStr, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return nil, false, fmt.Errorf("invalid remote address: %v", err)
	}

	remotePortInt, err := strconv.Atoi(remotePortStr)
	if err != nil {
		return nil, false, fmt.Errorf("invalid remote port: %v", err)
	}

	//这是对方通过STUN服务器获取的NAT端口，记下来后面避开使用，可能会因为STUN服务器断开连接（FIN、RST）导致用该洞的其他P2P连接中断（RST）。
	origRemotePortInt := remotePortInt

	if !inSameLAN {
		if p2pInfo.LocalNATType != "easy" && p2pInfo.RemoteNATType != "easy" {
			// [修改] LANProbeOnly 模式下跳过此检查
			if !lanProbeEnabled {
				return nil, false, fmt.Errorf("NAT type need at least one easy NAT for TCP hole punching")
			}
		}
		//换本地端口，因为之前这个端口连接过stun服务器，可能不久后会被STUN服务器关闭（FIN或RST）都可能影响在这个洞建立的其他会话。
		//p2p两端彼此约定增加100
		localAddr.Port = incPort(localAddr.Port, 100)
		p2pInfo.LocalLAN = localAddr.String()

		localNatAddr.Port = incPort(localNatAddr.Port, 100)
		p2pInfo.LocalNAT = localNatAddr.String()

		remoteLANAddr.Port = incPort(remoteLANAddr.Port, 100)
		p2pInfo.RemoteLAN = remoteLANAddr.String()
		remotePortInt = incPort(remotePortInt, 100)
		remoteAddr = net.JoinHostPort(remoteIP, strconv.Itoa(remotePortInt))
		p2pInfo.RemoteNAT = remoteAddr
	}

	timeoutMax := tcpTraversalTimeout(round, inSameLAN, p2pInfo.LANProbeOnly)
	timeoutPerconn := 6
	// Setup context and channels
	parentCtx := ctx
	attemptCtx, cancelAttempts := context.WithCancel(parentCtx)
	defer cancelAttempts()
	type ConnWithTag struct {
		Conn net.Conn
		Tag  string
	}
	connChan := make(chan ConnWithTag)
	errChan := make(chan error, 1)
	reportErr := func(err error) {
		// Accept and dialing run concurrently. A dial-side terminal error can race
		// with an accepted connection that has completed the punch ACK but has not
		// yet been committed to connChan. Give every TCP traversal a short,
		// cancelable grace period so that a successful commit wins that race.
		reportTraversalError(attemptCtx, errChan, err, tcpTraversalErrorGracePeriod)
	}
	punchAckPayload := []byte(deriveKeyForPayload(sessionUid, false))
	var punchAckSelector tcpPunchAckSelector
	var commitOnce sync.Once

	// Start listener
	lc := net.ListenConfig{Control: sessCtx.localControl(localAddr, netx.ControlTCP)}
	listener, err := lc.Listen(attemptCtx, network, localAddr.String())
	if err != nil {
		return nil, false, fmt.Errorf("failed to listen: %v", err)
	}
	defer listener.Close()
	//端口监听准备好了，开始P2P

	if round > 0 {
		err = Mqtt_P2P_Round_Sync(attemptCtx, sessionUid, sessCtx, isClient, round, 25*time.Second, logWriter)
		if err != nil {
			return nil, false, WrapUnRetryable(fmt.Errorf("failed to sync P2P round: %w", err))
		}
	}

	// Print connection info
	p2pInfoPrint(logWriter, p2pInfo)
	// [新增] 日志显示 LAN 探测状态
	if lanProbeEnabled {
		if p2pInfo.LANProbeOnly {
			p2pLogf(logWriter, "  - %-14s: enabled (LAN probe only mode)\n", "LAN Probe")
		} else {
			p2pLogf(logWriter, "  - %-14s: enabled\n", "LAN Probe")
		}
	}
	p2pLogf(logWriter, "  - %-14s: %s (reason: %s)\n", "Best Route", remoteAddr, routeReason)
	if isClient {
		p2pLogf(logWriter, "  - %-14s: connect start immediately\n", "Active Mode")
	} else if activeDialDelay == 0 {
		p2pLogf(logWriter, "  - %-14s: connect start immediately\n", "Passive Mode")
	} else {
		p2pLogf(logWriter, "  - %-14s: connect start after %s\n", "Passive Mode", activeDialDelay)
	}

	tryCommit := func(conn net.Conn, tag string) bool {
		committed := false
		commitOnce.Do(func() {
			select {
			case connChan <- ConnWithTag{Conn: conn, Tag: tag}:
				committed = true
				cancelAttempts()
			case <-attemptCtx.Done():
			}
		})

		<-attemptCtx.Done()

		if !committed {
			_ = conn.Close()
		}
		return committed
	}

	//打洞有时候有多个连接都打洞成功了，通过doHandshake实现双向确认，共同选择同一条连接，其他关闭
	doHandshake := func(conn net.Conn, isClient bool, tag string) error {
		const (
			handshakeTimeout      = 5 * time.Second
			handshakePollInterval = 250 * time.Millisecond
		)
		buf := make([]byte, len(punchAckPayload))
		if isClient {
			//所有C主动发送Ack
			_, writeErr := netx.WriteFullWithContext(attemptCtx, conn, punchAckPayload, handshakeTimeout, handshakePollInterval)
			if writeErr != nil {
				return fmt.Errorf("connection(%s) failed to write: %w", tag, writeErr)
			}

			//然后进入等待S回复ACK。
			n, readErr := netx.ReadFullWithContext(attemptCtx, conn, buf, handshakeTimeout, handshakePollInterval)

			if readErr != nil {
				return fmt.Errorf("connection(%s) failed to read: %w", tag, readErr)
			}
			if !bytes.Equal(buf[:n], punchAckPayload) {
				return fmt.Errorf("connection(%s) got invalid punchAckPayload", tag)
			}

			// 正常来说，只有一个S会回复；只允许一个收到回复的C成功。
			selected, _ := punchAckSelector.trySelect(nil)
			if !selected {
				return fmt.Errorf("connection(%s) not selected", tag)
			}
		} else {
			// S端尝试接收C, 然后从收到ACK的连接里只挑选一个回复ACK。确保只有一个C收到ACK，其他C都会关闭连接。
			n, readErr := netx.ReadFullWithContext(attemptCtx, conn, buf, handshakeTimeout, handshakePollInterval)
			if readErr != nil {
				return fmt.Errorf("connection(%s) failed to read: %w", tag, readErr)
			}
			if !bytes.Equal(buf[:n], punchAckPayload) {
				return fmt.Errorf("connection(%s) got invalid punchAckPayload", tag)
			}

			selected, selectErr := punchAckSelector.trySelect(func() error {
				written, writeErr := netx.WriteFullWithContext(attemptCtx, conn, punchAckPayload, handshakeTimeout, handshakePollInterval)
				if confirmErr := tcpPunchAckWriteError(written, len(punchAckPayload), writeErr); confirmErr != nil {
					return fmt.Errorf("connection(%s) failed to write: %w", tag, confirmErr)
				}
				return nil
			})
			if selectErr != nil {
				return selectErr
			}
			if !selected {
				return fmt.Errorf("connection(%s) not selected", tag)
			}
		}

		return nil
	}

	// Start accepting connections in goroutine
	doAccept := func() {
		deadline := time.Now().Add(timeoutMax)
		listener.(*net.TCPListener).SetDeadline(deadline)
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				if attemptCtx.Err() != nil {
					return
				}
				if netErr, ok := acceptErr.(net.Error); ok && netErr.Timeout() {
					return
				}
				reportErr(acceptErr)
				return
			}

			candidateErr := tcpValidateThenHandshake(
				func() error {
					peerIP, _, splitErr := net.SplitHostPort(conn.RemoteAddr().String())
					if splitErr != nil {
						return splitErr
					}
					remoteLANIP := extractIP(p2pInfo.RemoteLAN)
					if peerIP == remoteIP ||
						(sameNAT && similarLAN && IsSameLAN(peerIP, remoteIP)) ||
						(sameNAT && remoteLANIP != "" && peerIP == remoteLANIP) ||
						(lanProbeEnabled && (peerIP == remoteLANIP || IsSameLAN(peerIP, localAddr.IP.String()))) {
						return nil
					}
					return fmt.Errorf("unexpected peer connection from %s", peerIP)
				},
				func() error {
					return doHandshake(conn, isClient, "accept")
				},
			)
			if candidateErr == nil {
				tryCommit(conn, "accept")
				return
			}

			conn.Close()
			if inSameLAN {
				continue
			}
			reportErr(candidateErr)
			return
		}
	}

	// Start concurrent dialing
	doPunching := func() {
		if activeDialDelay > 0 {
			if err := netx.WaitContext(attemptCtx, activeDialDelay); err != nil {
				return
			}
		}

		// Setup worker pool for concurrent dialing
		var wg sync.WaitGroup
		workerChan := make(chan struct{}, MaxWorkers) // Semaphore for limiting concurrency

		// Function to try a single connection
		tryConnect := func(targetAddr string, localAddr *net.TCPAddr, reuseaddr bool, timeout_sec int, isClient bool, tag string) bool {
			defer wg.Done()
			<-workerChan // Release worker slot when done

			select {
			case <-attemptCtx.Done():
				return false
			default:
				dialer := &net.Dialer{
					Timeout: time.Duration(timeout_sec) * time.Second,
				}
				if localAddr != nil {
					dialer.LocalAddr = localAddr
					if reuseaddr {
						dialer.Control = netx.ControlTCP
					}
				}
				dialer.Control = sessCtx.localControl(localAddr, dialer.Control)

				conn, err := dialer.DialContext(attemptCtx, network, targetAddr)
				if err != nil {
					return false
				}
				err = doHandshake(conn, isClient, tag)
				if err != nil {
					conn.Close()
					return false
				}

				if tryCommit(conn, tag) {
					return true
				}
			}
			return false
		}

		// [新增] === LAN 直连探测 ===
		if lanProbeEnabled {
			select {
			case <-attemptCtx.Done():
				return
			default:
			}
			remoteLANAddr := p2pInfo.RemoteLAN
			p2pLogf(logWriter, "  ↑ LAN probe: trying direct connect to peer LAN address %s ...\n", remoteLANAddr)
			workerChan <- struct{}{} // Acquire worker slot
			wg.Add(1)
			go func() {
				success := tryConnect(remoteLANAddr, localAddr, true, 3, isClient, "lan-probe")
				if success {
					p2pLogf(logWriter, "  ✓ LAN probe: direct LAN connection succeeded!\n")
				}
			}()

			if p2pInfo.LANProbeOnly {
				// LANProbeOnly 模式：只等 LAN 探测结果，不做公网打洞
				wg.Wait()
				select {
				case <-attemptCtx.Done():
					return
				default:
				}
				reportErr(fmt.Errorf("LAN probe failed, no other punching method available"))
				return
			}
		}

		//相同子网的，以及easy对easy的，就尝试一下直接连接
		triedDirectDial := false
		if inSameLAN || (p2pInfo.LocalNATType == "easy" && p2pInfo.RemoteNATType == "easy") {
			p2pLogf(logWriter, "  ↑ Trying direct dial to peer...\n")
			for {
				select {
				case <-attemptCtx.Done():
					return
				case workerChan <- struct{}{}:
				}
				wg.Add(1)
				if tryConnect(remoteAddr, localAddr, true, timeoutPerconn, isClient, "dial") {
					return
				}
				triedDirectDial = true
				if !unsynchronizedSameLAN {
					break
				}
				if err := netx.WaitContext(attemptCtx, tcpUnsynchronizedSameLANRetryInterval); err != nil {
					return
				}
			}
			if !inSameLAN {
				if isClient {
					//easy - easy 失败，可能对方的洞口没开是不可以先碰的
					if err := netx.WaitContext(attemptCtx, 3*time.Second); err != nil {
						return
					}
					randomDstPort = true
				} else {
					randomSrcPort = true
				}
			}
		}

		maxRandomRounds := tcpRandomPunchMaxRounds(inSameLAN, p2pInfo.LocalNATType, p2pInfo.RemoteNATType)
		for i := 0; i < maxRandomRounds && (randomDstPort || randomSrcPort); i++ {
			select {
			case <-attemptCtx.Done():
				return
			default:
			}

			// Try random destination ports if needed
			if randomDstPort {
				randDstPorts := generateRandomPorts(PunchingRandomPortCount)
				p2pLogf(logWriter, "  ↑ Trying %d Random Destination Ports concurrently...\n", len(randDstPorts))
				burstSent := 0
				for _, port := range randDstPorts {
					if port == origRemotePortInt {
						//避开原来与STUN通讯的端口
						continue
					}
					select {
					case <-attemptCtx.Done():
						return
					case workerChan <- struct{}{}: // Acquire worker slot
						wg.Add(1)
						targetAddr := net.JoinHostPort(remoteIP, strconv.Itoa(port))
						go tryConnect(targetAddr, localAddr, true, timeoutPerconn, isClient, "RDP")
						burstSent++
						if !paceUDPPunchBurst(attemptCtx, burstSent) {
							return
						}
					}
				}
			}

			// Try random source ports if needed
			if randomSrcPort {
				randSrcPorts := generateRandomPorts(PunchingRandomPortCount)
				p2pLogf(logWriter, "  ↑ Trying %d Random Source Ports concurrently...\n", PunchingRandomPortCount)
				burstSent := 0
				for _, port := range randSrcPorts {
					if port == origLocalPort {
						//避开原来与STUN通讯的端口
						continue
					}
					newLocalAddr := &net.TCPAddr{
						IP:   append([]byte(nil), localAddr.IP...),
						Port: port,
						Zone: localAddr.Zone,
					}

					select {
					case <-attemptCtx.Done():
						return
					case workerChan <- struct{}{}: // Acquire worker slot
						if !triedDirectDial {
							// 第一个连接 EASY 目标先单独试探：若对端是公网/无防火墙可直接成功（触发 attemptCtx 取消立即退出）；
							// 否则即使首包提前失败也不抢跑，等到 tcpRSPBurstDelay（晚于 Passive 2s 开门发 RDP）再并发 RSP。
							triedDirectDial = true
							wg.Add(1)
							go tryConnect(remoteAddr, newLocalAddr, false, timeoutPerconn, isClient, "dial")
							if wait := tcpRSPBurstWait(activeDialDelay); wait > 0 {
								if err := netx.WaitContext(attemptCtx, wait); err != nil {
									return
								}
							}
						} else {
							wg.Add(1)
							go tryConnect(remoteAddr, newLocalAddr, false, timeoutPerconn, isClient, "RSP")
							burstSent++
							if !paceUDPPunchBurst(attemptCtx, burstSent) {
								return
							}
						}
					}
				}
			}

			// Wait for all workers to complete
			wg.Wait()
		}
		select {
		case <-attemptCtx.Done():
			return
		default:
		}
		reportErr(fmt.Errorf("all connection attempts failed"))
	}

	go doAccept()
	go doPunching()

	// Wait for results
	timer := time.NewTimer(timeoutMax)
	defer timer.Stop()
	select {
	case connInfo := <-connChan:
		cancelAttempts()
		if err := parentCtx.Err(); err != nil {
			_ = connInfo.Conn.Close()
			return nil, false, err
		}
		conn := connInfo.Conn    // 获取实际的连接对象
		connType := connInfo.Tag // 获取连接类型描述
		p2pLogf(logWriter, "P2P(TCP) connection established (%s)!\n", connType)
		return conn, isClient, nil
	case errCh := <-errChan:
		if err := parentCtx.Err(); err != nil {
			return nil, false, err
		}
		return nil, false, fmt.Errorf("P2P TCP hole punching failed: %w", errCh)
	case <-parentCtx.Done():
		return nil, false, parentCtx.Err()
	case <-timer.C:
		return nil, false, fmt.Errorf("P2P TCP hole punching failed: Timeout")
	}
}

// MqttWait waits for a peer wakeup. A zero timeout waits until ctx is canceled.
func MqttWait(ctx context.Context, sessionUid, localIP string, timeout time.Duration, logWriter io.Writer) (string, error) {
	tid, signal, err := MqttWaitSession(ctx, sessionUid, localIP, timeout, logWriter)
	if signal != nil {
		go func() {
			time.Sleep(5 * time.Second)
			signal.Close()
		}()
	}
	return tid, err
}

// MqttWaitSession waits for a peer wakeup and returns its signaling session.
// A zero timeout keeps waiting and reconnecting, including during startup
// outages, until a wakeup arrives or ctx is canceled.
func MqttWaitSession(ctx context.Context, sessionUid, localIP string, timeout time.Duration, logWriter io.Writer) (string, *MQTTSignalSession, error) {
	uid := deriveKeyForTopic("mqtt-topic-gonc-wait", sessionUid)
	topicSalt := "nat-exchange-wait/" + uid
	topic := topicFromSaltAndSessionUid(topicSalt, sessionUid)
	clientID := MQTT_GenerateClientID(TopicDesc_Signal, sessionUid, 0)
	logger := misc.NewLog(logWriter, "[MQTT] ", log.LstdFlags|log.Lmsgprefix)
	logger.Printf("Waiting for event on topic: %s across %d servers\n", topic, len(MQTTBrokerServers))

	var signal *MQTTSignalSession
	var err error
	if timeout == 0 {
		signal, _, _, err = startMQTTSignalSession(ctx, MQTTBrokerServers, clientID, localIP, logWriter)
	} else {
		signal, err = NewMQTTSignalSession(ctx, clientID, localIP, logWriter)
	}
	if err != nil {
		return "", nil, err
	}

	expectMsgPrefix := "SYN@"
	filterSYN := func(data string) (bool, error) {
		if !strings.HasPrefix(data, expectMsgPrefix) {
			return false, nil
		}
		return true, nil
	}

	recvData, srvIndex, err := MQTT_SecureExchangeWithSession(ctx, signal, EXMODE_waitOnly, "", topicSalt, sessionUid, timeout, filterSYN)
	if err != nil {
		signal.Close()
		return "", nil, err
	}
	logger.Printf("Received event: %s, (via %s)\n", string(recvData), signal.brokerName(srvIndex))
	if !strings.HasPrefix(recvData, "SYN@") {
		signal.Close()
		return "", nil, fmt.Errorf("not the expected message")
	}
	tid := strings.TrimPrefix(recvData, "SYN@")
	msgACK := "ACK@" + tid

	logger.Printf("Publishing ACK for message(%s) on topic: %s across %d servers\n", recvData, topic, len(MQTTBrokerServers))
	_, err = mqttSecurePublishWithSession(ctx, signal, msgACK, topicSalt, sessionUid, 15*time.Second, srvIndex)
	if err != nil {
		signal.Close()
		return "", nil, err
	}

	return tid, signal, err
}

type HelloPayload struct {
	Control []string
	App     string
	Param   string
}

func (h HelloPayload) String() string {
	a := h.AppString()
	if len(h.Control) == 0 && len(a) == 0 {
		return ""
	}
	c := ""
	if len(h.Control) != 0 {
		c = ";" + strings.Join(h.Control, ";")
	}
	if len(a) == 0 {
		return c
	} else {
		return c + "|" + a
	}
}

func (h HelloPayload) CtrlString() string {
	if len(h.Control) == 0 {
		return ""
	} else {
		return strings.Join(h.Control, ";")
	}
}

func (h HelloPayload) AppString() string {
	if h.App == "" {
		return ""
	}
	return h.App + "::" + h.Param
}

func (h *HelloPayload) SetControlValue(key, val string) {
	h.Control = append(h.Control, key+"="+val)
}

func (h HelloPayload) GetControlValue(key string) (string, bool) {
	key = strings.ToLower(key)

	for _, c := range h.Control {
		kv := strings.SplitN(c, "=", 2)
		if len(kv) != 2 {
			continue
		}
		if strings.ToLower(kv[0]) == key {
			return kv[1], true
		}
	}
	return "", false
}

func HelloPayloadFromString(topicSalt string) HelloPayload {
	var hp HelloPayload

	if topicSalt == "" {
		return hp
	}

	// 拆 Control | App
	parts := strings.SplitN(topicSalt, "|", 2)
	if len(parts) != 2 && len(parts) != 1 {
		return hp
	}

	controlPart := parts[0]
	appPart := ""
	if len(parts) == 2 {
		appPart = parts[1]
	}

	// 解析 Control：以 ; 开头，按 ; 分割
	ctrls := strings.Split(controlPart, ";")
	for i, c := range ctrls {
		// skip first item which is the real topicSalt
		if i >= 1 && c != "" {
			hp.Control = append(hp.Control, c)
		}
	}

	// 解析 App::Param
	if appPart != "" {
		ap := strings.SplitN(appPart, "::", 2)
		hp.App = ap[0]
		if len(ap) == 2 {
			hp.Param = ap[1]
		}
	}

	return hp
}

func ParseMQTTHelloPayload(topicSalt string) (control, app, prefix string) {
	parts := strings.SplitN(topicSalt, "|", 2)
	if len(parts) != 2 {
		return
	}

	control = parts[0]
	app = parts[1]

	if p := strings.SplitN(app, "::", 2); len(p) == 2 {
		prefix = p[0]
	}
	return
}

func MQTTHello(ctx context.Context, sessionUid, localIP string, helloPayload HelloPayload, timeout time.Duration, logWriter io.Writer) (string, error) {
	tid, signal, err := MQTTHelloSession(ctx, sessionUid, localIP, helloPayload, timeout, logWriter)
	if signal != nil {
		go func() {
			time.Sleep(5 * time.Second)
			signal.Close()
		}()
	}
	return tid, err
}

func MQTTHelloSession(ctx context.Context, sessionUid, localIP string, helloPayload HelloPayload, timeout time.Duration, logWriter io.Writer) (string, *MQTTSignalSession, error) {
	uid := deriveKeyForTopic("mqtt-topic-gonc-wait", sessionUid)
	topicSalt := "nat-exchange-wait/" + uid
	topic := topicFromSaltAndSessionUid(topicSalt, sessionUid)
	clientID := MQTT_GenerateClientID(TopicDesc_Signal, sessionUid, 0)
	logger := misc.NewLog(logWriter, "[MQTT] ", log.LstdFlags|log.Lmsgprefix)
	logger.Printf("Pushing Hello to topic %s across %d servers\n", topic, len(MQTTBrokerServers))

	signal, err := NewMQTTSignalSession(ctx, clientID, localIP, logWriter)
	if err != nil {
		return "", nil, err
	}

	tid, err := secure.GenerateSecureRandomString(10)
	if err != nil {
		signal.Close()
		return "", nil, fmt.Errorf("generate salt failed: %v", err)
	}
	tid += helloPayload.String()
	msgSYN := "SYN@" + tid
	msgACK := "ACK@" + tid

	filterACK := func(data string) (bool, error) {
		if !strings.HasPrefix(data, "ACK@") {
			return false, nil
		}
		return true, nil
	}

	recvData, srvIndex, err := mqttSecureExchangeWithPolicy(ctx, signal, EXMODE_mutual, msgSYN, topicSalt, sessionUid, timeout, filterACK, mqttExchangePolicy{hello: true, slowHello: timeout > 30*time.Second})
	if err != nil {
		signal.Close()
		return "", nil, err
	}
	if recvData != msgACK {
		signal.Close()
		return "", nil, fmt.Errorf("not the expected message")
	}

	logger.Printf("Hello operation completed (via %s). tid: %s\n", signal.brokerName(srvIndex), tid)
	return tid, signal, nil
}

// getNetworkPriority assigns a numerical priority to network types. Higher value means higher priority.
func getNetworkPriority(network string) int {
	switch network {
	case "tcp6":
		return 4
	case "tcp4":
		return 3
	case "udp6":
		return 2
	case "udp4":
		return 1
	default:
		return 0 // Unknown network types have lowest priority
	}
}

// getNATTypePriority assigns a numerical priority to NAT types. Higher value means higher priority.
func getNATTypePriority(natType string) int {
	switch natType {
	case "easy":
		return 4
	case "hard":
		return 3
	case "symm":
		return 2
	case "relay":
		return 1
	default:
		return 0 // Unknown NAT types have lowest priority
	}
}

// SortP2PAddressInfos takes a slice of *P2PAddressInfo pointers, sorts it based on the specified
// priority, and returns the sorted slice. The original slice is not modified.
func SortP2PAddressInfos(addrs []*P2PAddressInfo) []*P2PAddressInfo {
	// 创建一个副本进行排序，以避免修改原始切片（如果它被其他地方引用）。
	// 如果你希望原地修改原始切片，可以跳过这一步，直接对 'addrs' 进行排序。
	sortedAddrs := make([]*P2PAddressInfo, len(addrs))
	copy(sortedAddrs, addrs)

	// 使用 sort.Slice 对指针切片进行排序
	sort.Slice(sortedAddrs, func(i, j int) bool {
		a := sortedAddrs[i] // 'a' 是 *P2PAddressInfo
		b := sortedAddrs[j] // 'b' 是 *P2PAddressInfo

		// 优雅地处理潜在的 nil 指针：nil 指针优先级最低
		if a == nil {
			return false // b (非nil) 在 a (nil) 之前
		}
		if b == nil {
			return true // a (非nil) 在 b (nil) 之前
		}

		// 1. 主要排序：按网络类型优先级
		netPriorityA := getNetworkPriority(a.Network)
		netPriorityB := getNetworkPriority(b.Network)

		if netPriorityA != netPriorityB {
			return netPriorityA > netPriorityB // 优先级高的在前
		}

		// 2. 次要排序：按 NAT 类型（如果网络类型相同）
		// 结合本地和远程 NAT 类型的优先级分数
		localNATPriorityA := getNATTypePriority(a.LocalNATType)
		remoteNATPriorityA := getNATTypePriority(a.RemoteNATType)
		combinedNATPriorityA := localNATPriorityA + remoteNATPriorityA

		localNATPriorityB := getNATTypePriority(b.LocalNATType)
		remoteNATPriorityB := getNATTypePriority(b.RemoteNATType)
		combinedNATPriorityB := localNATPriorityB + remoteNATPriorityB

		if combinedNATPriorityA != combinedNATPriorityB {
			return combinedNATPriorityA > combinedNATPriorityB // 组合分数高的在前
		}

		// 3. 确定性 tiebreaker：使用方向无关的地址排序，确保两端一致
		// 对每个条目，取 local 和 remote 地址中较小的作为 key1，较大的作为 key2
		addrA1, addrA2 := a.LocalNAT+"|"+a.LocalLAN, a.RemoteNAT+"|"+a.RemoteLAN
		if addrA1 > addrA2 {
			addrA1, addrA2 = addrA2, addrA1
		}
		addrB1, addrB2 := b.LocalNAT+"|"+b.LocalLAN, b.RemoteNAT+"|"+b.RemoteLAN
		if addrB1 > addrB2 {
			addrB1, addrB2 = addrB2, addrB1
		}
		if addrA1 != addrB1 {
			return addrA1 < addrB1
		}
		return addrA2 < addrB2
	})

	return sortedAddrs
}

func incPort(port, add int) int {
	if port+add > 65535 {
		return 1024 + (port+add)%65535
	}
	return port + add
}

func ParseMQTTServerV3(input string) (string, url.Values, error) {
	safeParams := make(url.Values)
	u, err := url.Parse(input)
	if err != nil {
		return input, safeParams, err
	}

	q := u.Query()
	q.Set("_host", u.Hostname())
	q.Set("_port", u.Port())
	q.Set("_scheme", u.Scheme)
	// 构造 paho 能理解的 broker
	u.RawQuery = ""
	return u.String(), q, nil
}
