# Triage workflow: let Claude build your mail queue

Triage mode can mark, star, label, archive, move and trash. This guide sets it up so Claude
**highlights** what matters and **proposes** the rest, while you stay in control of anything that
makes mail disappear from view.

## The idea

1. **Claude reads and reports.** It goes through your Inbox read-only (reading never marks anything
   as read) and gives you a queue in the chat: per message a one-line summary, why it matters, and a
   recommendation (reply, pay, read, archive, unsubscribe, ignore).
2. **Claude highlights.** It puts one of two labels on the messages that need you. The messages stay
   in the Inbox; the label is a coloured chip in every Proton client and a one-click filter.
3. **You approve the rest.** Archiving or moving mail only happens when you say yes to each call.
   The approval prompt shows each message's subject and sender, and the server refuses a message
   whose subject or sender doesn't match what the prompt showed.

## Labels

Create these once in Proton (Settings → Folders and labels → Add label). The server never creates
labels.

| Label | Colour | Meaning |
|---|---|---|
| `Claude: Action` | red | You need to do something: a payment or invoice due, a deadline, tax/legal/government mail, a security alert for one of your accounts (from the real sender), a real person waiting for your reply. |
| `Claude: Read` | yellow | Worth your attention, nothing to do: a statement, an important update, a reply you were waiting for that needs no answer. |

Everything else gets no label. Claude may *recommend* archiving it, and only archives it with your
approval.

Why a label and not something else:

- **Not a folder:** moving an important mail out of the Inbox hides it, the opposite of highlighting.
- **Not the star:** stars stay yours, so "I starred this" and "Claude thinks this matters" never mix.
- **Not unread:** easy to lose when you skim on a phone.
- **Labels are reversible and non-destructive:** removing the label is the undo, and the message
  never moves.

When you've handled a message, remove the label yourself, or ask Claude to `remove_label` it (with your
approval).

## Permissions

Highlighting is the safe direction. If a crafted email tricks Claude into labelling it
`Claude: Action`, the worst case is one extra thing to look at. Archiving, moving and marking read
are what a malicious email would want, because they hide mail. So:

| Tool | Setting | Why |
|---|---|---|
| `list_folders`, `search_messages`, `read_message` | Always allow | read-only |
| `add_label` | Always allow (or Needs approval, if you prefer) | only adds a highlight; limit it to the two triage labels with `allowed_labels` (below), or it can apply any existing label |
| `remove_label` | Needs approval | it can un-highlight something; without `allowed_labels` (below) it could also strip your own labels |
| `flag`, `unflag` | Needs approval | your stars stay yours |
| `mark_read`, `mark_unread` | Needs approval | read state is your signal |
| `archive`, `move_to_folder` | Needs approval | makes mail leave the Inbox |
| `trash` | Blocked (or Needs approval) | not needed for triage |

**Claude Desktop:** Settings → Connectors → proton-mail → Permissions, set each tool as above. Use
**Manual** mode for triage chats: in Auto mode, Desktop's automated check may let a "Needs approval"
tool run without asking.

**Claude Code:** put this in `~/.claude/settings.json`, replacing any `mcp__proton-mail__*` entries
already in `"permissions"` (for example a preset from the README). Rules are evaluated deny → ask →
allow, so an old `ask` or `deny` entry for `add_label` would override the `allow` below. `ask` rules
prompt even in auto mode.

```json
{
  "permissions": {
    "allow": [
      "mcp__proton-mail__list_folders",
      "mcp__proton-mail__search_messages",
      "mcp__proton-mail__read_message",
      "mcp__proton-mail__add_label"
    ],
    "ask": [
      "mcp__proton-mail__remove_label",
      "mcp__proton-mail__flag", "mcp__proton-mail__unflag",
      "mcp__proton-mail__mark_read", "mcp__proton-mail__mark_unread",
      "mcp__proton-mail__archive", "mcp__proton-mail__move_to_folder"
    ],
    "deny": ["mcp__proton-mail__trash"]
  }
}
```

The server must be the full build (`proton-bridge-mcp`, not `proton-bridge-mcp-readonly`) in triage mode for the
label tools to exist: `proton-bridge-mcp mode triage`, then
restart Claude Desktop or start a new Claude Code session.

## Server-side limits

Permissions live in the client; these live in the server's own config and hold whatever the client allows. For
the queue above, enable only the label tools and only the two labels:

```toml
[triage]
enabled = true
tools = ["add_label", "remove_label"]   # remove_label is the undo; drop it to make undoing manual
allowed_labels = ["Claude: Action", "Claude: Read"]
```

Archiving then needs a change to the config, not just a "yes" in a chat. Add `readable_folders` (see the README)
to keep the server out of folders the triage doesn't need.

## The `/mail-triage` skill (Claude Code)

[`examples/claude-code/skills/mail-triage/SKILL.md`](../examples/claude-code/skills/mail-triage/SKILL.md)
holds the rules above, so every run is consistent. Install it once from the Homebrew tap's copy of this
repository (run `brew update` first so it is current):

```sh
mkdir -p ~/.claude/skills/mail-triage
cp "$(brew --repo edelmann-dev/proton-bridge-mcp)/examples/claude-code/skills/mail-triage/SKILL.md" \
  ~/.claude/skills/mail-triage/
```

Then, in Claude Code:

```text
/mail-triage
/mail-triage since 2026-12-01
/mail-triage only unread, and propose what to archive
```

Edit the skill to add your own rules, for example "mail from my tax advisor is always Action" or
"never archive anything from my bank".

In Claude Desktop, paste the body of the skill into a Project's instructions, or start a chat with
it.

## Limits worth knowing

- Search can't exclude messages that already carry a label. Claude checks the label folders and skips
  what's already there, and a date window ("since yesterday") keeps repeat runs short.
- A search returns only the newest `max_results` matches (25 by default, configurable up to 100 in
  `config.toml`) and reports the total. The skill searches one day at a time and narrows a busy day
  (unread only, or by sender), and says how many messages it couldn't cover.
- Starred and label views in Bridge can take 10 to 40 seconds to reflect a change made a moment ago.
  The change itself is immediate.
- At most 25 messages per write call; Claude batches larger sets.
