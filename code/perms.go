package main

// The permission matrix from PHASE2-DESIGN.md §4, as code. Every handler calls
// can()/canTarget() at the top and nothing else decides access. perms_test.go checks
// every cell of the matrix, so a change here without a test change is a red flag.
//
// Ranks inside a channel, low → high:
//
//	0 none      not a member (and the channel must look non-existent to you)
//	1 readonly  may read
//	2 member    may post
//	3 mod       kick/ban/mute lower ranks, topic, invites, delete any message,
//	            rotate an e2e channel's key
//	4 admin     + promote/demote below own rank, channel settings
//	5 owner     + purge, delete channel, transfer ownership
//	6 server admin   acts as above-owner in every channel; untouchable by channel staff
//	7 server owner   the one account nobody can ban; can act on server admins
//
// Server-level rank: 0 guest, 1 user, 2 admin, 3 owner.

const (
	rankNone     = 0
	rankReadonly = 1
	rankMember   = 2
	rankMod      = 3
	rankAdmin    = 4
	rankOwner    = 5
	rankSrvAdmin = 6
	rankSrvOwner = 7
)

var roleRank = map[string]int{"readonly": rankReadonly, "member": rankMember, "mod": rankMod, "admin": rankAdmin, "owner": rankOwner}
var rankRole = map[int]string{rankReadonly: "readonly", rankMember: "member", rankMod: "mod", rankAdmin: "admin", rankOwner: "owner", rankSrvAdmin: "server admin", rankSrvOwner: "server owner"}

type act int

const (
	actRead      act = iota // read history, see the channel exists
	actMembers              // list members
	actSend                 // post text / files
	actDelOwn               // delete own message
	actTopic                // set topic
	actInvite               // create invite codes
	actAdd                  // add an existing account directly
	actKick                 // (target rank must be lower)
	actBan                  // (target rank must be lower)
	actMute                 // (target rank must be lower)
	actDelAny               // delete anyone's message
	actRevokeAny            // revoke invites made by others
	actRole                 // change roles (target and new role below own rank)
	actSettings             // retention / max file / msg rate / readonly
	actPurge                // bulk delete
	actDelete               // delete the channel
	actTransfer             // hand ownership to someone else
	actE2ERotate            // force a new channel key (e2e channels only)
	actStore                // switch channel storage mode (hub <-> peers)
	actFileFetch            // download / announce / serve a channel's files
)

// need is the minimum channel rank per action.
var need = map[act]int{
	actRead: rankReadonly, actMembers: rankReadonly, actFileFetch: rankReadonly,
	actSend: rankMember, actDelOwn: rankMember,
	actTopic: rankMod, actInvite: rankMod, actAdd: rankMod, actKick: rankMod, actBan: rankMod, actMute: rankMod, actDelAny: rankMod,
	actRevokeAny: rankAdmin, actRole: rankAdmin, actSettings: rankAdmin,
	// mod, like kick and ban: whoever can remove someone can also change the key
	actE2ERotate: rankMod,
	actPurge:     rankOwner, actDelete: rankOwner, actTransfer: rankOwner, actStore: rankOwner,
}

// can says whether a channel rank may perform an action.
func can(rank int, a act) bool { return rank >= need[a] }

// canTarget implements the "≤" rule: you may act on someone only if you outrank them,
// and nobody but the server owner may act on a server admin. Prevents mod-vs-mod wars
// and channel staff ejecting the people who run the hub.
func canTarget(actor, target int) bool {
	if target >= rankSrvAdmin && actor != rankSrvOwner {
		return false
	}
	return actor > target
}

// canE2ERotate says whether a rank in ch may force a new e2e key. In a channel it is
// actE2ERotate. A DM has no ranks above member, so there either of its two members may;
// everyone else has rankNone in it (rankIn) and never gets this far.
func canE2ERotate(rank int, ch *Channel) bool {
	if ch.isDM() {
		return rank == rankMember
	}
	return can(rank, actE2ERotate)
}

// canSend folds the channel's read-only flag in: in an announcements channel only
// mods and above may post, whatever their membership role says.
func canSend(rank int, ch *Channel) bool {
	if !can(rank, actSend) {
		return false
	}
	if ch.Readonly && rank < rankMod {
		return false
	}
	return true
}

// canOfferFile says whether a rank in ch may offer a peer-stored file (same rules as posting).
func canOfferFile(rank int, ch *Channel) bool { return canSend(rank, ch) }

// ---- server level -----------------------------------------------------------

const (
	srvGuest = 0
	srvUser  = 1
	srvAdmin = 2
	srvOwner = 3
)

func srvRank(u *User) int {
	switch u.Role {
	case "owner":
		return srvOwner
	case "admin":
		return srvAdmin
	case "guest":
		return srvGuest
	}
	return srvUser
}

// rankIn is a user's effective rank inside a channel.
//
// A DM is checked first: its two members are plain members and everyone else, the
// server owner and admins included, has no rank at all, so a DM looks non-existent to
// them everywhere. Nobody outranks anybody inside a DM, so no moderation action passes.
func (h *hub) rankIn(u *User, ch *Channel) int {
	if ch.isDM() {
		if canUseDM(u) && ch.Members[u.ID] != nil {
			return rankMember
		}
		return rankNone
	}
	switch srvRank(u) {
	case srvOwner:
		return rankSrvOwner
	case srvAdmin:
		return rankSrvAdmin
	case srvGuest:
		if ch.Default {
			return rankMember
		}
		return rankNone
	}
	m := ch.Members[u.ID]
	if m == nil {
		return rankNone
	}
	return roleRank[m.Role]
}

// canDM says whether a may open a DM with b: both are accounts, they are different
// people, and they are both members of at least one channel (not a DM), or a DM link
// connected them once. There is no server setting to open DMs to everyone.
func (h *hub) canDM(a, b *User) bool {
	if !canUseDM(a) || !canUseDM(b) || a.ID == b.ID {
		return false
	}
	if _, ok := h.st.DMPairs[dmPairKey(a.ID, b.ID)]; ok {
		return true
	}
	for _, ch := range h.st.Channels {
		if !ch.isDM() && ch.Members[a.ID] != nil && ch.Members[b.ID] != nil {
			return true
		}
	}
	return false
}

func canCreateChannel(u *User, s *Settings) bool {
	r := srvRank(u)
	return canGrantChannelRole(u, "owner") && (r >= srvAdmin || (r == srvUser && s.AllowUserChannels))
}

// canUseChannelStore says whether a channel may use store ("hub" or "peers") under the
// hub's policy: when hub-wide store=peers is set, peers is the only allowed choice.
func canUseChannelStore(store string, s *Settings) bool {
	if store != storeHub && store != storePeers {
		return false
	}
	return s == nil || s.Store != storePeers || store == storePeers
}

func canUseDM(u *User) bool { return u != nil && !u.Bot && srvRank(u) != srvGuest }

func canKeyBackup(u *User) bool { return u != nil && srvRank(u) != srvGuest }

func canCreateInvite(u *User, rank int) bool { return !u.Bot && can(rank, actInvite) }

func canGrantServerRole(u *User, role string) bool {
	return !u.Bot || (role != "admin" && role != "owner")
}

func canGrantChannelRole(u *User, role string) bool {
	return !u.Bot || roleRank[role] <= rankMod
}

// canServerAct covers admin-only server commands (useradd, userban, audit, stats).
func canServerAct(u *User) bool { return srvRank(u) >= srvAdmin }

// canServerTarget: server admins act only on lower server ranks; the owner on anyone but itself.
func canServerTarget(actor, target *User) bool {
	if actor.ID == target.ID {
		return false
	}
	return srvRank(actor) > srvRank(target)
}

func isServerOwner(u *User) bool { return srvRank(u) == srvOwner }

// Server admins can set extension policy. Other server settings need the owner.
func canEditHubSettings(u *User, args map[string]string) bool {
	_, extOnly := args["ext_policy"]
	return isServerOwner(u) || (canServerAct(u) && len(args) == 1 && extOnly)
}

// ---- your data: account delete and restore (account.go) ----------------------

// canDeleteAccount: anyone with an account may delete it, except the last server owner,
// who has to hand the hub to someone else first. owners counts the server owners, u
// included.
func canDeleteAccount(u *User, owners int) bool {
	if srvRank(u) == srvGuest {
		return false
	}
	return !isServerOwner(u) || owners > 1
}

// canRestore: bringing an account back from an export is a server admin action.
func canRestore(u *User) bool { return canServerAct(u) }

// canRestoreInto says whether a restore may put the account back into a channel. A
// verified export records memberships this hub itself wrote. Anything else is only a
// claim, so the restoring admin must be able to invite there themselves. actorRank is
// the admin's rank in the channel; in a DM it is none, so an unverified zip never
// reaches one.
func canRestoreInto(verified bool, actorRank int) bool { return verified || can(actorRank, actInvite) }

// restoreServerRole is the server role a restored account gets. Only the server owner
// grants admin (as with usermod), and ownership is never restored: a hub has one owner.
func restoreServerRole(old string, actor *User) string {
	if old == "admin" && isServerOwner(actor) {
		return "admin"
	}
	return "user"
}

// restoreChanRole is the channel role a restored membership gets: the old one, unless
// it is not below the restoring admin's own rank in that channel, or it is owner and the
// channel has an owner already. Then it is member. A role restore never grants more
// than the person doing it holds.
func restoreChanRole(old string, actorRank int, ownerTaken bool) string {
	r := roleRank[old]
	if r == 0 || r >= actorRank || (old == "owner" && ownerTaken) {
		return "member"
	}
	return old
}
