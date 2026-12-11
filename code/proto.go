package main

// Wire protocol: newline-delimited JSON over TCP (TLS when the hub runs -tls/-public).
// One struct, `Msg`, is the only frame type; `t` says what it is and the other fields
// are used as documented in PROTOCOL.md. Frames are flat and additive: new fields never
// break old clients, renamed fields do. The `hello` frame is versioned (`v`), nothing else.

// version is set at release time: -ldflags "-X main.version=2.1.0" (see .goreleaser.yaml).
var version = "2.1.0-dev"

const (
	protoVersion = 3 // 3 adds caps (hello/ok) and DMs; 2 and 1 are still accepted
	appName      = "backchannel"
	binName      = "bch"
)

// Msg is the single wire type. One JSON object per line.
type Msg struct {
	extAction  func()
	localNonce []byte   // client-internal only: AES-GCM nonce of a downloaded e2e peer file
	ExtPolicy  string   `json:"ext_policy,omitempty"`
	T          string   `json:"t"` // frame type, see PROTOCOL.md
	Bot        bool     `json:"bot,omitempty"`
	BotUsers   []string `json:"bot_users,omitempty"`

	// envelope
	V   int    `json:"v,omitempty"`   // hello/ok: protocol version (absent = v1)
	RID string `json:"rid,omitempty"` // request id, echoed on the reply
	Ch  string `json:"ch,omitempty"`  // channel name
	CID int64  `json:"cid,omitempty"` // channel id (hub log only; clients ignore)

	// messages / files
	ID       int64    `json:"id,omitempty"`        // hub-assigned, monotonic across all channels
	Re       int64    `json:"re,omitempty"`        // msg: id of a quoted text message in this channel
	Seq      int64    `json:"seq,omitempty"`       // peers: per-channel consecutive sequence number (msg, fileoffer, deleted, synced)
	TS       int64    `json:"ts,omitempty"`        // unix millis, UTC
	From     string   `json:"from,omitempty"`      // sender (username, guest nick, or device for clip)
	By       string   `json:"by,omitempty"`        // moderator who did it (deleted/kicked/banned/...)
	Text     string   `json:"text,omitempty"`      // body, reason, or status text
	WireText string   `json:"wire_text,omitempty"` // local archive only: original ciphertext for e2e peers replay; never sent on wire
	Name     string   `json:"name,omitempty"`      // file name; cmd name; v1 hello nick
	WireName string   `json:"wire_name,omitempty"` // local archive only: original ciphertext filename for e2e peers fileoffer replay; never sent on wire
	Size     int64    `json:"size,omitempty"`
	FID      string   `json:"fid,omitempty"`
	FIDs     []string `json:"fids,omitempty"` // filehave: batch of held peer file ids
	Sha      string   `json:"sha256,omitempty"`
	Hist     bool     `json:"hist,omitempty"` // replayed from history
	IDs      []int64  `json:"ids,omitempty"`  // purged/expired: message ids removed
	Seqs     []int64  `json:"seqs,omitempty"` // purged/expired (peers): sequence numbers removed
	Sig      string   `json:"sig,omitempty"`  // peers: hub Ed25519 signature over the message/fileoffer header

	// peer storage catch-up (histreq / histdata; never persisted or replayed by the hub)
	After  int64 `json:"after,omitempty"`  // histreq/histdata: seq > after · synced (peers): catch-up floor
	Before int64 `json:"before,omitempty"` // histreq/histdata: optional exclusive upper seq bound (0 = latest)
	Msgs   []Msg `json:"msgs,omitempty"`   // histdata: signed messages replayed by a peer
	Done   bool  `json:"done,omitempty"`   // histdata: true when no online peer had messages in the requested range

	// hello / ok
	Token    string     `json:"token,omitempty"`    // legacy shared token (guest access, v1 hubs)
	Since    int64      `json:"since,omitempty"`    // sub (and v1 hello): replay ids > since
	Last     int64      `json:"last,omitempty"`     // synced: last id in channel
	Device   string     `json:"device,omitempty"`   // hello: client label ("mac", "win-work")
	Auth     *Auth      `json:"auth,omitempty"`     // hello v2
	Pub      string     `json:"pub,omitempty"`      // hello: this device's X25519 identity public key (base64)
	HubPub   string     `json:"hub_pub,omitempty"`  // ok (cap peers): hub's Ed25519 signing public key (base64, raw)
	User     string     `json:"user,omitempty"`     // ok: your username
	Role     string     `json:"role,omitempty"`     // ok: your server role; role event: new channel role
	Session  string     `json:"session,omitempty"`  // ok: session token (only after password/invite login)
	Channels []ChanInfo `json:"channels,omitempty"` // ok / res(channels, create, join)
	Limits   *LimitInfo `json:"limits,omitempty"`   // ok
	Users    []string   `json:"users,omitempty"`    // who / v1 ok
	Until    int64      `json:"until,omitempty"`    // muted/banned: unix millis

	// end-to-end encryption (see ENCRYPTION.md and e2e.go)
	Epoch    int    `json:"epoch,omitempty"`     // msg/file: the key epoch it was sealed with · keyreq/keyshare: which epoch · settings: channel's current epoch
	ToUser   string `json:"to_user,omitempty"`   // keyshare: recipient account
	ToDevice string `json:"to_device,omitempty"` // keyshare: recipient device label
	FromUser string `json:"from_user,omitempty"` // keyreq (hub-filled): requester's account
	FromDev  string `json:"from_dev,omitempty"`  // keyreq (hub-filled): requester's device label
	FromPub  string `json:"from_pub,omitempty"`  // keyreq/keyshare: sender's device public key (base64)
	Wrapped  string `json:"wrapped,omitempty"`   // keyshare: base64(nonce||ciphertext) wrapping the channel key
	Peers    []Peer `json:"peers,omitempty"`     // res: e2epeers

	// cmd / res / err
	Code  string            `json:"code,omitempty"`  // err/res: machine-readable error code
	OK    bool              `json:"ok,omitempty"`    // res
	Args  map[string]string `json:"args,omitempty"`  // cmd · res/prefs: part, parts when a long text is split (prefs.go)
	Lines []string          `json:"lines,omitempty"` // res: tabular output
	Link  string            `json:"link,omitempty"`  // res to invite: bch://join link · res to dmlink: bch://dm link

	// ok, to a client that listed cap relay, over TLS only: other ways to reach this hub
	Addrs []string `json:"addrs,omitempty"` // HOST:PORT candidates, as in invite links
	Relay string   `json:"relay,omitempty"` // wss://HOST/h/<hub id>

	// capabilities (v3): hello lists what the client understands, ok what the hub supports
	Caps []string `json:"caps,omitempty"`
	// ok and policy (v3): the hub's typing setting is off, whatever the person chose
	TypingOff bool `json:"typing_off,omitempty"`
}

// Capabilities a v3 hub can announce in `ok.caps`. A client uses a feature only when the
// hub lists it; a client lists the ones it understands in `hello.caps`, and the hub sends
// frames that belong to a capability only to sessions that listed it.
const (
	capDM        = "dm"     // cmd dm, cmd dmlink, ChanInfo.kind "dm"
	capTyping    = "typing" // typing frames (typing.go)
	capReply     = "re"     // msg.re
	capPrefs     = "prefs"  // cmd prefs, prefs push frames (prefs.go)
	capMe        = "me"     // cmd me, export, deleteaccount; GET /export/TOKEN, POST /restore (account.go)
	capRelay     = "relay"  // ok.addrs and ok.relay; announced only while the hub uses a relay (relay.go)
	capPeers     = "peers"  // store=peers channels, signed headers, histreq/histdata, fileoffer/filehave/filepull/filenack, ok.hub_pub (peers.go, peers_files.go)
	capKeyBackup = "keybackup"
)

func isFileMsg(t string) bool { return t == "file" || t == "fileoffer" }

// hubCaps is what every hub announces. Later features append to it. capRelay is added
// per hub, when it has a relay.
var hubCaps = []string{capDM, capTyping, capPrefs, capMe, capPeers, capKeyBackup, capReply}

// clientCaps is what this client announces in hello.
var clientCaps = []string{capDM, capTyping, capPrefs, capMe, capRelay, capPeers, capKeyBackup, capReply}

func hasCap(caps []string, c string) bool {
	for _, x := range caps {
		if x == c {
			return true
		}
	}
	return false
}

// Peer is one currently-connected device of a channel member, for key distribution.
type Peer struct {
	Bot    bool   `json:"bot,omitempty"`
	User   string `json:"user"`
	Device string `json:"device"`
	Pub    string `json:"pub"`
}

func botName(name string, bot bool) string {
	if bot {
		return name + " [bot]"
	}
	return name
}

// Auth is the v2 hello credential. Exactly one of the three forms is used:
//
//	{session}                     resume a saved session
//	{user, pass}                  password login → server returns a new session
//	{invite, user, pass}          redeem an invite that allows sign-up → creates the account
//	{user, pass, register:true}   open registration (only if the hub allows it)
type Auth struct {
	Session  string `json:"session,omitempty"`
	User     string `json:"user,omitempty"`
	Pass     string `json:"pass,omitempty"`
	Invite   string `json:"invite,omitempty"`
	Register bool   `json:"register,omitempty"`
}

// ChanInfo describes one channel as the receiving user sees it.
type ChanInfo struct {
	Bot      bool   `json:"bot,omitempty"` // your membership is a bot account
	Name     string `json:"name"`
	Topic    string `json:"topic,omitempty"`
	Role     string `json:"role,omitempty"` // your role in it ("" = server admin visiting)
	Unread   int    `json:"unread,omitempty"`
	Last     int64  `json:"last,omitempty"` // last message id
	Readonly bool   `json:"readonly,omitempty"`
	Members  int    `json:"members,omitempty"`
	Default  bool   `json:"default,omitempty"`
	Expire   int64  `json:"expire,omitempty"` // seconds; messages older than this self-destruct
	E2E      bool   `json:"e2e,omitempty"`    // end-to-end encrypted: hub only ever sees ciphertext
	Epoch    int    `json:"epoch,omitempty"`  // e2e: current key epoch (0 if not e2e)
	Kind     string `json:"kind,omitempty"`   // "" = channel, "dm" = direct messages between two accounts
	Store    string `json:"store,omitempty"`  // "hub" (default) or "peers" (hub keeps no message bodies)
	Seq      int64  `json:"seq,omitempty"`    // peers: highest per-channel sequence number so far
	UID      string `json:"uid,omitempty"`    // identity of this channel: differs when a name is deleted and used again
}

const (
	kindDM     = "dm"
	storeHub   = "hub"
	storePeers = "peers"
)

func storeMode(s string) string {
	if s == storePeers {
		return storePeers
	}
	return storeHub
}

// LimitInfo tells a client what the hub will accept from it.
type LimitInfo struct {
	MaxMsg    int   `json:"max_msg"`              // bytes
	MaxFile   int64 `json:"max_file"`             // bytes
	QuotaLeft int64 `json:"quota_left,omitempty"` // bytes; 0 = unlimited/not applicable
}

// Error codes. Anywhere a response would differ based on secret state (does this
// channel exist? is that a real user?) the same code AND text must be returned.
const (
	codeAuth      = "auth"      // bad credentials / session expired
	codeBanned    = "banned"    // server-wide ban
	codeNoChan    = "nochan"    // no such channel OR not a member — identical on purpose
	codePerm      = "perm"      // you lack the role
	codeRateLimit = "ratelimit" // slow down
	codeTooLong   = "toolong"   // message too large
	codeMuted     = "muted"
	codeReadonly  = "readonly"
	codeBadArg    = "badarg"
	codeBusy      = "busy"   // filenack: still a holder, cannot send right now
	codeLimit     = "limit"  // quota / max users / max channels
	codeExists    = "exists" // name taken
	codeNotFound  = "notfound"
	codeGuest     = "guest"    // guests can't do that
	codeConflict  = "conflict" // stale key backup revision
)

const textNoChan = "no such channel"

// textChanDeleted is the `removed` text for a deleted channel; clients drop its archive.
const textChanDeleted = "channel deleted"

// textNoUser answers every refused `cmd dm`: unknown name, someone you share no channel
// with, and an unknown, used or expired DM link. Identical on purpose, so DMs cannot be
// used to find out who has an account.
const textNoUser = "no such user"
