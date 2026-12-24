# rexweb

Browser panes for [Rex](https://www.superlogical.com/rex). Each pane is a real
WebKit browser, the engine that Safari uses. It sits beside your terminal.
You and your agents can script it.

<img src="docs/hero.png" alt="A Rex window with a shell on the left running rexweb commands, and a browser pane on the right showing a to-do app on localhost:3000 that the commands just added a task to.">

## Install

You need:

- macOS 14 or later (Apple silicon or Intel).
- [Rex](https://www.superlogical.com/rex/docs/installation) with a working `rex` command. Check with `rex version`.
- The Xcode command line tools. Check with `xcode-select -p`.
- `jq`.

```sh
git clone https://github.com/acoyfellow/rexweb
cd rexweb && ./install.sh
```

The script asks no questions. It is safe to run again. It does these steps:

1. It checks the requirements. It says how to fix each one that fails.
2. It builds `RexWeb.app` into `~/Applications` and links the `rexweb` command into `~/.local/bin`.
3. It saves the path of `rex` in `~/.rexweb/config.json` as `rex_bin`.
4. It adds `require("rexweb").setup{}` to Rex's `init.lua`. It checks the file with `rex config check`. If the check fails, it restores the backup.
5. It runs `rexweb doctor`.

If `~/.local/bin` is not on your PATH, the script prints the exact line to add.

Do not share a built `RexWeb.app`. It is signed only for your Mac. Build it
from the repo.

### Update

```sh
git pull && ./install.sh
```

Reinstalling restarts RexWeb. Open panes go blank for about 2 seconds. Then
they come back.

### Uninstall

```sh
./uninstall.sh
```

If `links` is on, the script turns it off first. macOS asks you to confirm.
Then the script closes browser panes. It removes the app, the CLI, and the Lua
module. Add `--purge` to also delete `~/.rexweb` and the cookie and site data.

## Use it

Press **`Shift-Cmd-B`** in Rex, or pick **Open Browser Pane** from the command
palette. From a shell:

```sh
rexweb open localhost:3000
rexweb open docs.rs --split=below
rexweb open --tab github.com
```

Browser panes show only while their Rex window is open on screen. A browser
pane behaves like any other Rex pane. You can split it, resize it,
zoom it, move it to another tab, or close it. Its header shows the page title.

`rexweb open` prints the block ID of the new pane. Then it waits for the page
to load. If the page fails to load, it still prints the ID. It also writes
`Error: ...` to stderr and exits 1. It warns you if Rex is not showing the
pane. Use `--no-wait` to skip the wait.

| In a browser pane | |
| --- | --- |
| `Cmd-L` | Address bar |
| `Cmd-R` | Reload |
| `Shift-Cmd-R` | Reload without cache |
| `Cmd-[` / `Cmd-]` | Back / forward |
| `Cmd-+` / `Cmd--` / `Cmd-0` | Zoom |
| `Cmd-W` | Close the pane |
| `Shift-Cmd-B` | Open another browser pane beside it |
| `Cmd`-click a link | Open it in a new pane |
| `Ctrl-Opt-Arrow` | Move to the Rex pane in that direction |
| `` Ctrl-Opt-` `` | Back to Rex |

Right-click and choose **Inspect Element** for Web Inspector.

### Open Rex's links in Rex

```sh
rexweb links on
```

A person must be at the screen. macOS shows a dialog to confirm the default
browser.

Links that you click in Rex now open in a browser pane beside the pane you
clicked in. Links from other apps, and from `open` in a shell, still go to your
previous browser. RexWeb becomes your default browser. It checks where each
link came from and passes the rest on. `rexweb links off` restores your
previous browser.

## Drive it from scripts and agents

```sh
$ id=$(rexweb open --focus=false localhost:3000)
$ rexweb snapshot -b "$id"
Launch list
http://localhost:3000/

Elements:
[e1] text "New task"
[e2] button "Add"
[e3] checkbox "Write the README" [checked]

$ rexweb type -b "$id" --submit e1 'Ship it'
$ rexweb eval -b "$id" 'document.querySelector("#meta").textContent'
"2 of 4 done"
```

| Command | |
| --- | --- |
| `nav URL` | Go to a page and wait for it to load |
| `snapshot` | Number the controls on the page (`e1`, `e2`, ...) and print its text |
| `click TARGET` | Click `e2` or a CSS selector, with a real mouse click |
| `type TARGET TEXT` | Fill a field; `--clear`, `--submit` |
| `press KEY` | `enter`, `tab`, `escape`, arrows, ... |
| `eval JS` | Run JavaScript, `await` included; prints JSON |
| `wait` | Wait until `--selector` matches, `--text` appears, or the page loads |
| `screenshot [PATH]` | Save a PNG |
| `console` | The page's console messages and uncaught errors, with stacks; `--errors`, `--clear`, `--since N` |
| `network` | Its requests: fetch/XHR status and time, document status, failed loads; `--failed` |
| `viewport SIZE` | Lay the page out at `mobile`, `tablet`, `laptop`, `desktop`, `WIDTH` or `WIDTHxHEIGHT`; `reset` |
| `appearance MODE` | `dark`, `light` or `auto` for `prefers-color-scheme` |
| `record start`, `record stop [PATH]` | Record the page as MP4 or GIF, with the agent's clicks and typing outlined (needs ffmpeg) |
| `pick` | Turn on the element picker and wait for the person to click something |
| `picks` | Elements picked with Cmd-C: HTML, React source file and line, selectors, a cropped PNG |
| `annotate` | Open the notes panel: the person marks elements with what to change and presses Send |
| `back`, `forward`, `reload`, `info`, `ls`, `focus`, `close` | |

Scripts and agents must keep the ID from `open` and pass it with `-b ID`.
Without `-b`, a command acts on the most recently used pane. That pane can
belong to someone else. `-b` also accepts an ID suffix or part of the page title. Most
commands take `--json`. `rexweb COMMAND --help` shows the rest.

`click`, `type`, and `press` need the pane on screen. If it isn't, they fail
after about a second. `snapshot`, `eval`, and `screenshot` work either way.

[AGENTS.md](AGENTS.md) is the guide for coding agents. `rexweb skill` prints
the same guide.

## Signing in

All browser panes share one profile. It survives restarts. You sign in to a
site once.

**Passkeys and security keys do not work.** macOS offers them only to browsers
that Apple approves. An app that you build yourself is not one of them. If your
single sign-on needs a passkey, sign in with Chrome. Then bring the session
over:

```sh
rexweb cookies import --domain example.com --domain idp.example.com --reload
```

A person must be at the screen. macOS asks for the **Chrome Safe Storage** key
in a Keychain prompt. After the import of your identity provider's session,
sites that sign in through it work until that session expires. Leave out
`--domain` to import every Chrome cookie.

Sign-in popups open in their own window. This lets them hand the result back to
the page.

## Configure

In `~/.config/rex/init.lua`:

```lua
require("rexweb").setup{
  key = "shift+cmd+b",  -- false for no shortcut
  split = "right",      -- right, left, above, or below
  ratio = 0.5,          -- the browser's share of the split
  home = "",            -- a new pane's page; empty focuses the address bar
}
```

### Layout

RexWeb reads Rex's own settings and follows them. These include the pane style
(comfortable or compact), the toolbar layout and auto-hide, the sidebar, and
the pane headers. Floating panes and full screen work too.

`~/.rexweb/config.json` has these keys:

| Key | Meaning |
| --- | --- |
| `search_url` | Search address. Use `%s` for the query. |
| `links` | `"split"` (default) or `"tab"`. |
| `fallback_browser` | Bundle ID of the browser for other links, such as `com.apple.Safari`. |
| `rex_bin` | Path of the `rex` command. `install.sh` sets it. |
| `port` | Port of the local RexWeb server. |
| `remotes` | Labels of Rex hosts whose sessions get browser panes. `rexweb remote add` sets it. |
| `show_actions` | `false` stops outlining what agents click and type. Default `true`. |

If a pane sits off its place, set `top`, `left`, `right`, `bottom`, `gap`,
`header`, or `radius`. Values are in points. They replace the values that
RexWeb detects.

Restart RexWeb after you edit the file: `pkill -x RexWeb`.

## Sessions on other machines

Rex can show a session that runs on another machine, such as a Mac mini you
reach with `rex -S mac-mini`. rexweb can put a browser pane in that session too.
RexWeb still runs on the Mac in front of you: it lays the page over the remote
pane and loads it here, so only the layout and HTTP cross the network, not
pixels.

```sh
rexweb remote add mac-mini     # a label from: rex hosts
```

This gives your Mac a port of its own on that machine and writes it, with your
token, to `~/.rexweb/viewers` there. It also copies `rexweb-pane` there and adds
the machine to `remotes` in `~/.rexweb/config.json`. RexWeb then keeps
`rex -S mac-mini forward share` running, so a pane there reaches it. If the
connection drops, RexWeb tries again after 3 seconds, then less often, up to once
a minute, and at once when your Mac wakes. After updating rexweb, run
`remote add` again.

On the remote machine, run `rexweb open localhost:3000`. If rexweb isn't installed
there, open a browser pane beside the current pane with:

```sh
rex split --split=right --shell=none -- ~/.rexweb/rexweb-pane localhost:3000
```

The remote machine can have a RexWeb of its own, and several Macs can view it. A
pane opens on the Mac you're using it from: the one Rex says owns the pane, or
else one that shows it. When you use it from another Mac, the page moves there. It
loads again at the same URL, with that Mac's cookies, so what you typed into it is
lost. The `rexweb` command on the remote machine finds the pane wherever it is.

A remote pane's `localhost` means the remote machine: RexWeb reaches it through
`rex -S mac-mini forward open`, on the same port number when it's free here, so
links and redirects keep working.

- The remote machine needs `jq` and `curl`.
- A remote pane shows only while a Rex app on this Mac displays its session.
- `rexweb record` works only for a pane drawn on the machine you run it on. The
  screenshots `rexweb picks` lists are on the Mac that draws the pane.
- `rexweb doctor` says whether each machine reaches your RexWeb, and why not.
- `rexweb remote ls` lists the hosts, `rexweb remote remove HOST` stops it.

## Troubleshooting

- Run `rexweb doctor`. It prints one `ok` or `FAIL` line for each check. It exits 1 if any check fails. Fix each `FAIL` line as it says.
- To restart RexWeb, run `pkill -x RexWeb`. Panes come back within 2 seconds.
- If the Rex server restarts, browser panes come back as plain shells. Close them and open new ones.
- If the problem stays, run `./install.sh` again.

## How it works

<img src="docs/how-it-works.svg" alt="A Rex window holds a terminal pane running rexweb-pane. A WebKit window from RexWeb.app sits exactly over that pane's body. RexWeb.app follows the layout, and the rexweb CLI talks to it over localhost.">

Rex draws its own panes. It cannot show a web page in one. A browser pane is a
terminal pane that runs `rexweb-pane`. A borderless WebKit window from
`RexWeb.app` lies over it. RexWeb reads the layout from Rex's API and follows
it with `rex events`. It keeps each window directly above its Rex window. It
hides the window when its pane is not on screen.

RexWeb listens on 127.0.0.1 only. Every request needs the token in
`~/.rexweb/token` (mode 600). RexWeb refuses requests from web pages.

For `console` and `network`, RexWeb adds a script at the start of every page
and frame. It wraps `console`, `fetch` and `XMLHttpRequest`, always calling
through to the originals, and listens for errors. The page can only add
entries to its own pane's log, which stays in RexWeb's memory. One side
effect: Safari's Web Inspector shows that script as the source of console
messages.

On localhost, 127.0.0.1, `*.localhost` and file pages, RexWeb also loads
[React Grab](https://github.com/aidenybai/react-grab) (MIT) from
`vendor/react-grab`, pinned and checked against npm's hash by
`vendor/react-grab/update.sh`. RexWeb starts it with telemetry off, removes
its Google Fonts import, and keeps "open in editor" from going to
react-grab.com, so it makes no requests beyond the page's own server. RexWeb
takes picks only from the top page of those origins. If your app already loads
React Grab, RexWeb uses that copy and adds its plugin.

To tell the agent what to change, use React Grab's Comment (select an
element, press Enter, type) or run `rexweb annotate`. Each note gets a
numbered marker on the page and a row in a notes panel; add as many as you
like, then press Send. RexWeb keeps every note as a pick, and pastes the batch
into the agent's pane with `rex send`: the pane that ran `rexweb annotate`, or
else the only pane in the tab running Claude or Codex. It checks that pane's
foreground program just before sending and never sends to a shell. A comment
also lands on the clipboard, as React Grab's copies do.

One side effect: clicking into a page makes RexWeb the active app, so Rex's
title bar dims.

## License

MIT. rexweb is a community project. Superlogical does not maintain or endorse
it. Thanks to them for Rex, and for the open API that made this possible.
