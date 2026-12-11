package main

import "testing"

// Every cell of PHASE2-DESIGN.md §4. If you add an action, add its row here.
func TestPermissionMatrix(t *testing.T) {
	ranks := []int{rankReadonly, rankMember, rankMod, rankAdmin, rankOwner, rankSrvAdmin, rankSrvOwner}
	names := map[int]string{rankReadonly: "readonly", rankMember: "member", rankMod: "mod", rankAdmin: "admin", rankOwner: "owner", rankSrvAdmin: "srvadmin", rankSrvOwner: "srvowner"}
	//                                readonly member mod admin owner srvadmin srvowner
	table := map[act][]bool{
		actRead:      {true, true, true, true, true, true, true},
		actMembers:   {true, true, true, true, true, true, true},
		actSend:      {false, true, true, true, true, true, true},
		actDelOwn:    {false, true, true, true, true, true, true},
		actTopic:     {false, false, true, true, true, true, true},
		actInvite:    {false, false, true, true, true, true, true},
		actAdd:       {false, false, true, true, true, true, true},
		actKick:      {false, false, true, true, true, true, true},
		actBan:       {false, false, true, true, true, true, true},
		actMute:      {false, false, true, true, true, true, true},
		actDelAny:    {false, false, true, true, true, true, true},
		actRevokeAny: {false, false, false, true, true, true, true},
		actRole:      {false, false, false, true, true, true, true},
		actSettings:  {false, false, false, true, true, true, true},
		actE2ERotate: {false, false, true, true, true, true, true},
		actPurge:     {false, false, false, false, true, true, true},
		actDelete:    {false, false, false, false, true, true, true},
		actTransfer:  {false, false, false, false, true, true, true},
		actStore:     {false, false, false, false, true, true, true},
		actFileFetch: {true, true, true, true, true, true, true},
	}
	for a, row := range table {
		for i, r := range ranks {
			if got := can(r, a); got != row[i] {
				t.Errorf("can(%s, act %d) = %v, want %v", names[r], a, got, row[i])
			}
		}
	}
	if can(rankNone, actRead) {
		t.Error("non-members must not read")
	}
	if can(rankNone, actFileFetch) {
		t.Error("non-members must not fetch files")
	}
}

func TestCanTarget(t *testing.T) {
	cases := []struct {
		actor, target int
		want          bool
	}{
		{rankMod, rankMember, true},
		{rankMod, rankMod, false}, // no mod-vs-mod wars
		{rankAdmin, rankMod, true},
		{rankOwner, rankAdmin, true},
		{rankMod, rankOwner, false},
		{rankOwner, rankSrvAdmin, false}, // channel staff can't touch hub staff
		{rankSrvAdmin, rankSrvAdmin, false},
		{rankSrvOwner, rankSrvAdmin, true},
		{rankSrvAdmin, rankOwner, true},
		{rankSrvOwner, rankSrvOwner, false},
	}
	for _, c := range cases {
		if got := canTarget(c.actor, c.target); got != c.want {
			t.Errorf("canTarget(%d,%d)=%v want %v", c.actor, c.target, got, c.want)
		}
	}
}

func TestCanSendReadonlyChannel(t *testing.T) {
	ro := &Channel{Readonly: true}
	if canSend(rankMember, ro) || canOfferFile(rankMember, ro) {
		t.Error("members must not post or offer files in a read-only channel")
	}
	if !canSend(rankMod, ro) || !canOfferFile(rankMod, ro) {
		t.Error("mods must post and offer files in a read-only channel")
	}
	if canSend(rankReadonly, &Channel{}) || canOfferFile(rankReadonly, &Channel{}) {
		t.Error("readonly role must not post or offer files")
	}
	if !canOfferFile(rankMember, &Channel{}) || canOfferFile(rankNone, &Channel{}) {
		t.Error("canOfferFile member/none check failed")
	}
}

func TestServerRanks(t *testing.T) {
	owner := &User{ID: 1, Role: "owner"}
	admin := &User{ID: 2, Role: "admin"}
	user := &User{ID: 3, Role: "user"}
	guest := &User{ID: -4, Role: "guest"}
	for _, row := range []struct {
		user *User
		want bool
	}{{owner, true}, {admin, true}, {user, true}, {guest, false}, {nil, false}} {
		if got := canKeyBackup(row.user); got != row.want {
			t.Errorf("canKeyBackup(%v) = %v, want %v", row.user, got, row.want)
		}
	}
	s := &Settings{}
	if !canCreateChannel(admin, s) || canCreateChannel(user, s) || canCreateChannel(guest, s) {
		t.Error("channel creation defaults wrong")
	}
	s.AllowUserChannels = true
	if !canCreateChannel(user, s) || canCreateChannel(guest, s) {
		t.Error("allow_user_channels wrong")
	}
	if !canServerTarget(owner, admin) || canServerTarget(admin, owner) || canServerTarget(admin, admin) || !canServerTarget(admin, user) {
		t.Error("server target rule wrong")
	}
	h := &hub{}
	ch := &Channel{Members: map[int64]*Membership{}}
	if h.rankIn(owner, ch) != rankSrvOwner || h.rankIn(admin, ch) != rankSrvAdmin || h.rankIn(user, ch) != rankNone {
		t.Error("rankIn server roles wrong")
	}
	def := &Channel{Default: true, Members: map[int64]*Membership{}}
	if h.rankIn(guest, def) != rankMember || h.rankIn(guest, ch) != rankNone {
		t.Error("guest rank wrong")
	}
}

// A DM: its two members are plain members and nothing more; everyone else, the server
// owner and admins included, has no rank in it, so it is invisible to them.
func TestDMRanks(t *testing.T) {
	owner := &User{ID: 1, Name: "owner", Role: "owner"}
	admin := &User{ID: 2, Name: "admin", Role: "admin"}
	ann := &User{ID: 3, Name: "ann", Role: "user"}
	ben := &User{ID: 4, Name: "ben", Role: "user"}
	carl := &User{ID: 5, Name: "carl", Role: "user"}
	guest := &User{ID: -6, Role: "guest"}
	dm := &Channel{Kind: kindDM, DMUsers: []int64{3, 4}, Members: map[int64]*Membership{
		3: {Role: "member"}, 4: {Role: "member"},
	}}
	h := &hub{}
	for _, u := range []*User{ann, ben} {
		if r := h.rankIn(u, dm); r != rankMember {
			t.Errorf("rankIn(%s, dm) = %d, want member", u.Name, r)
		}
	}
	for _, u := range []*User{owner, admin, carl, guest} {
		if r := h.rankIn(u, dm); r != rankNone {
			t.Errorf("rankIn(%s, dm) = %d, want none", u.Role, r)
		}
	}
	// an admin who is somehow listed as a member still gets only member rank
	dm.Members[2] = &Membership{Role: "owner"}
	if r := h.rankIn(admin, dm); r != rankMember {
		t.Errorf("admin listed in a dm: rank %d, want member", r)
	}
	delete(dm.Members, 2)
	// a DM member can read, fetch files, send and delete their own messages, and nothing else
	allowed := map[act]bool{actRead: true, actMembers: true, actFileFetch: true, actSend: true, actDelOwn: true}
	for _, a := range []act{actRead, actMembers, actFileFetch, actSend, actDelOwn, actTopic, actInvite, actAdd, actKick, actBan,
		actMute, actDelAny, actRevokeAny, actRole, actSettings, actE2ERotate, actPurge, actDelete, actTransfer, actStore} {
		if got := can(h.rankIn(ann, dm), a); got != allowed[a] {
			t.Errorf("dm member can(act %d) = %v, want %v", a, got, allowed[a])
		}
		if can(h.rankIn(owner, dm), a) || can(h.rankIn(admin, dm), a) {
			t.Errorf("server staff must have no rights on DM for act %d", a)
		}
	}
	// key rotation is the one exception: either member, nobody else
	for u, want := range map[*User]bool{ann: true, ben: true, owner: false, admin: false, carl: false, guest: false} {
		if got := canE2ERotate(h.rankIn(u, dm), dm); got != want {
			t.Errorf("canE2ERotate(%s, dm) = %v, want %v", u.Role+" "+u.Name, got, want)
		}
	}
	for r, want := range map[int]bool{rankNone: false, rankReadonly: false, rankMember: false, rankMod: true,
		rankAdmin: true, rankOwner: true, rankSrvAdmin: true, rankSrvOwner: true} {
		if got := canE2ERotate(r, &Channel{}); got != want {
			t.Errorf("canE2ERotate(rank %d, channel) = %v, want %v", r, got, want)
		}
	}
	if canTarget(h.rankIn(ann, dm), h.rankIn(ben, dm)) {
		t.Error("one dm member can target the other")
	}
}

func TestCanDM(t *testing.T) {
	ann := &User{ID: 3, Name: "ann", Role: "user"}
	ben := &User{ID: 4, Name: "ben", Role: "user"}
	carl := &User{ID: 5, Name: "carl", Role: "user"}
	dave := &User{ID: 6, Name: "dave", Role: "user"}
	guest := &User{ID: -7, Role: "guest"}
	bot := &User{ID: 8, Name: "echo", Role: "user", Bot: true}
	st := newState()
	st.Channels[1] = &Channel{ID: 1, Name: "general", Default: true, Members: map[int64]*Membership{3: {}, 4: {}}}
	// ann and carl share only a DM, which doesn't count
	st.Channels[2] = &Channel{ID: 2, Name: "@ann+carl", Kind: kindDM, DMUsers: []int64{3, 5}, Members: map[int64]*Membership{3: {}, 5: {}}}
	st.DMPairs[dmPairKey(6, 3)] = 1 // ann and dave met through a DM link
	st.DMPairs[dmPairKey(8, 3)] = 1
	h := &hub{st: st}
	cases := []struct {
		a, b *User
		want bool
	}{
		{ann, ben, true},   // share #general
		{ben, ann, true},   // symmetric
		{ann, carl, false}, // only a DM in common
		{ann, dave, true},  // DM link
		{dave, ann, true},  // pair key is order-independent
		{ben, dave, false}, // nothing in common
		{ann, ann, false},  // self
		{ann, guest, false},
		{guest, ann, false},
		{ann, nil, false},
		{ann, bot, false},
		{bot, ann, false},
	}
	for _, c := range cases {
		an, bn := "<nil>", "<nil>"
		if c.a != nil {
			an = c.a.Name
		}
		if c.b != nil {
			bn = c.b.Name
		}
		if got := h.canDM(c.a, c.b); got != c.want {
			t.Errorf("canDM(%s, %s) = %v, want %v", an, bn, got, c.want)
		}
	}
}

func TestBotPermissions(t *testing.T) {
	bot := &User{Role: "user", Bot: true}
	user := &User{Role: "user"}
	for _, tc := range []struct {
		name      string
		got, want bool
	}{
		{"server admin", canGrantServerRole(bot, "admin"), false},
		{"server owner", canGrantServerRole(bot, "owner"), false},
		{"server user", canGrantServerRole(bot, "user"), true},
		{"channel admin", canGrantChannelRole(bot, "admin"), false},
		{"channel owner", canGrantChannelRole(bot, "owner"), false},
		{"channel moderator", canGrantChannelRole(bot, "mod"), true},
		{"channel member", canGrantChannelRole(bot, "member"), true},
		{"create channel", canCreateChannel(bot, &Settings{AllowUserChannels: true}), false},
		{"bot invite", canCreateInvite(bot, rankMod), false},
		{"human invite", canCreateInvite(user, rankMod), true},
		{"DM link", canUseDM(bot), false},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

func TestAccountDeleteAndRestorePerms(t *testing.T) {
	owner := &User{ID: 1, Name: "owner", Role: "owner"}
	admin := &User{ID: 2, Name: "admin", Role: "admin"}
	user := &User{ID: 3, Name: "ann", Role: "user"}
	guest := &User{ID: -4, Role: "guest"}

	// deleteaccount: everyone with an account, except the last server owner
	del := []struct {
		u      *User
		owners int
		want   bool
	}{
		{user, 1, true},
		{admin, 1, true},
		{owner, 1, false},
		{owner, 2, true},
		{guest, 1, false},
	}
	for _, c := range del {
		if got := canDeleteAccount(c.u, c.owners); got != c.want {
			t.Errorf("canDeleteAccount(%s, owners=%d) = %v, want %v", c.u.Role, c.owners, got, c.want)
		}
	}

	// restore into a channel: a verified zip is the hub's own record; otherwise the
	// admin needs to be able to invite there (never true in a DM)
	into := []struct {
		verified bool
		rank     int
		want     bool
	}{
		{true, rankNone, true},
		{false, rankNone, false},
		{false, rankMember, false},
		{false, rankMod, true},
		{false, rankSrvAdmin, true},
	}
	for _, c := range into {
		if got := canRestoreInto(c.verified, c.rank); got != c.want {
			t.Errorf("canRestoreInto(%v, rank %d) = %v, want %v", c.verified, c.rank, got, c.want)
		}
	}

	// restore: server admins and the owner only
	for u, want := range map[*User]bool{owner: true, admin: true, user: false, guest: false} {
		if got := canRestore(u); got != want {
			t.Errorf("canRestore(%s) = %v, want %v", u.Role, got, want)
		}
	}

	// a restored server role is never above what the restorer could grant
	srv := []struct {
		old   string
		actor *User
		want  string
	}{
		{"owner", owner, "user"},
		{"admin", owner, "admin"},
		{"admin", admin, "user"},
		{"user", admin, "user"},
	}
	for _, c := range srv {
		if got := restoreServerRole(c.old, c.actor); got != c.want {
			t.Errorf("restoreServerRole(%s by %s) = %s, want %s", c.old, c.actor.Role, got, c.want)
		}
	}

	// channel roles: kept below the restorer's rank; owner only into an ownerless channel
	ch := []struct {
		old        string
		actorRank  int
		ownerTaken bool
		want       string
	}{
		{"member", rankSrvAdmin, true, "member"},
		{"mod", rankSrvAdmin, true, "mod"},
		{"admin", rankSrvAdmin, true, "admin"},
		{"owner", rankSrvAdmin, true, "member"},
		{"owner", rankSrvAdmin, false, "owner"},
		{"readonly", rankSrvAdmin, true, "readonly"},
		{"admin", rankAdmin, false, "member"},
		{"mod", rankAdmin, false, "mod"},
		{"bogus", rankSrvOwner, false, "member"},
	}
	for _, c := range ch {
		if got := restoreChanRole(c.old, c.actorRank, c.ownerTaken); got != c.want {
			t.Errorf("restoreChanRole(%s, rank %d, taken %v) = %s, want %s", c.old, c.actorRank, c.ownerTaken, got, c.want)
		}
	}
}

func TestExtensionPolicyPermissions(t *testing.T) {
	for _, row := range []struct {
		role       string
		ext, other bool
	}{
		{"guest", false, false}, {"user", false, false}, {"admin", true, false}, {"owner", true, true},
	} {
		u := &User{Role: row.role}
		if canEditHubSettings(u, map[string]string{"ext_policy": "none"}) != row.ext ||
			canEditHubSettings(u, map[string]string{"ext_policy": "none", "typing": "off"}) != row.other {
			t.Errorf("wrong setting permissions for %s", row.role)
		}
	}
}

func TestPeerStorePermissions(t *testing.T) {
	// Hub-wide store=peers is server-owner only (through canEditHubSettings).
	for _, row := range []struct {
		role string
		want bool
	}{
		{"guest", false}, {"user", false}, {"admin", false}, {"owner", true},
	} {
		if got := canEditHubSettings(&User{Role: row.role}, map[string]string{"store": storePeers}); got != row.want {
			t.Errorf("canEditHubSettings(%s, store=peers) = %v, want %v", row.role, got, row.want)
		}
	}
	// Channel store policy: hub allows both when Settings.Store is empty/"hub", only peers when Settings.Store == "peers".
	defaultSet := &Settings{}
	peersSet := &Settings{Store: storePeers}
	if !canUseChannelStore(storeHub, defaultSet) || !canUseChannelStore(storePeers, defaultSet) || canUseChannelStore("bogus", defaultSet) {
		t.Error("default hub store policy wrong")
	}
	if canUseChannelStore(storeHub, peersSet) || !canUseChannelStore(storePeers, peersSet) || canUseChannelStore("bogus", peersSet) {
		t.Error("peers-only hub store policy wrong")
	}
}
