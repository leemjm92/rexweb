import AppKit
import CommonCrypto
import SQLite3
import CoreGraphics
import Network
import Security
import WebKit

/// A machine whose Rex sessions this Mac shows. `port` is the port on it that reaches this RexWeb.
struct Remote: Equatable { let host: String; let port: Int }

struct Config {
  var top: Double?, left: Double?, right: Double?, bottom: Double?
  var gap: Double?, header: Double?, radius: Double?
  var port = 18802
  var searchURL = "https://www.google.com/search?q=%s"
  var fallbackBrowser = ""
  var linkTarget = "split"
  var rexBin = ""
  var remotes: [Remote] = []
  var showActions = true // outline what agents click and type
  var configError: String?

  static let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".rexweb")

  static func findRex() -> String {
    let fm = FileManager.default
    let home = fm.homeDirectoryForCurrentUser.path
    var candidates: [String] = []
    for root in ["/Applications", "\(home)/Applications"] {
      for app in ["Rex", "Rex Beta"] {
        candidates.append("\(root)/\(app).app/Contents/Helpers/Rex Server.rex/Contents/MacOS/rex")
      }
    }
    candidates += ["/opt/homebrew/bin/rex", "/usr/local/bin/rex", "\(home)/.local/bin/rex"]
    return candidates.first { fm.isExecutableFile(atPath: $0) } ?? "rex"
  }

  static func load() -> Config {
    var c = Config()
    defer {
      if let bin = ProcessInfo.processInfo.environment["REX_BIN"], !bin.isEmpty { c.rexBin = bin }
      if c.rexBin.isEmpty { c.rexBin = findRex() }
    }
    let url = dir.appendingPathComponent("config.json")
    guard let data = try? Data(contentsOf: url) else { return c }
    guard let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
      c.configError = "~/.rexweb/config.json isn't a valid JSON object"
      return c
    }
    func n(_ k: String) -> Double? { (o[k] as? NSNumber)?.doubleValue }
    c.top = n("top"); c.left = n("left"); c.right = n("right"); c.bottom = n("bottom")
    c.gap = n("gap"); c.header = n("header"); c.radius = n("radius")
    if let b = o["show_actions"] as? Bool { c.showActions = b }
    if let p = o["port"] as? NSNumber { c.port = p.intValue }
    if let b = o["rex_bin"] as? String { c.rexBin = b }
    if let u = o["search_url"] as? String {
      if u.contains("%s") { c.searchURL = u } else { c.configError = "search_url needs %s where the query goes" }
    }
    if let f = o["fallback_browser"] as? String { c.fallbackBrowser = f }
    // {"host", "port"}; a bare host is from before each Mac had its own port there
    c.remotes = (o["remotes"] as? [Any] ?? []).compactMap { any in
      let d = any as? [String: Any]
      guard let host = any as? String ?? d?["host"] as? String, !host.isEmpty else { return nil }
      return Remote(host: host, port: (d?["port"] as? NSNumber)?.intValue ?? c.port)
    }
    if let t = o["links"] as? String {
      if ["tab", "split"].contains(t) { c.linkTarget = t } else { c.configError = "links must be \"split\" or \"tab\"" }
    }
    return c
  }
}

var config = Config.load()

enum Auth {
  static let file = Config.dir.appendingPathComponent("token")

  static let token: String = {
    let fm = FileManager.default
    try? fm.createDirectory(at: Config.dir, withIntermediateDirectories: true)
    if let t = try? String(contentsOf: file, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines), t.count >= 32 {
      try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
      return t
    }
    var bytes = [UInt8](repeating: 0, count: 32)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    let t = bytes.map { String(format: "%02x", $0) }.joined()
    fm.createFile(atPath: file.path, contents: Data(t.utf8), attributes: [.posixPermissions: 0o600])
    return t
  }()

  static func matches(_ given: String?) -> Bool {
    guard let given else { return false }
    let a = Array(given.utf8), b = Array(token.utf8)
    guard a.count == b.count else { return false }
    return zip(a, b).reduce(0) { $0 | ($1.0 ^ $1.1) } == 0
  }
}

struct Insets: Equatable {
  var top, left, right, bottom, gap, header, radius: Double
  var floatHeader = 36.0
  var floatTop = 38.0, floatLeft = 0.0, floatRight = 0.0
}

enum RexChrome {
  static let domain = "com.superlogical.rex" as CFString

  static func value(_ key: String) -> Any? {
    CFPreferencesCopyAppValue("Workspace.\(key)" as CFString, domain)
  }

  static func read() -> Insets {
    CFPreferencesAppSynchronize(domain)
    let compact = value("paneDensity") as? String == "compact"
    let e = compact ? 0.0 : 8.0
    var i = compact
      ? Insets(top: 41, left: e, right: e, bottom: e, gap: 2, header: 35, radius: 0)
      : Insets(top: 46, left: e, right: e, bottom: e, gap: 8, header: 36, radius: 10)
    let headers = value("paneHeaderVisibility") as? String
      ?? (((value("showsPaneHeaders") as? NSNumber)?.boolValue ?? true) ? "always" : "never")
    if headers != "always" { i.header = 0; i.floatHeader = 0 }
    let toolbar = value("toolbarBehavior") as? String ?? "alwaysShow"
    i.floatTop = i.top - e
    if value("tabStyle") as? String != "vertical", toolbar != "alwaysShow" { i.top = e; i.floatTop = 0 }
    if value("tabStyle") as? String == "vertical" {
      i.top = e
      i.floatTop = 38
      let collapsed = (value("sidebarCollapsed") as? NSNumber)?.boolValue ?? false
      if !collapsed {
        // Rex saves sidebarWidth only once the sidebar is resized; until then it is 240.
        let w = (value("sidebarWidth") as? NSNumber)?.doubleValue ?? 240
        if value("sidebarPosition") as? String == "right" { i.right = w; i.floatRight = w } else { i.left = w; i.floatLeft = w; i.floatTop = 0 }
      }
    }
    if let t = config.top { i.top = t }
    if let l = config.left { i.left = l }
    if let r = config.right { i.right = r }
    if let b = config.bottom { i.bottom = b }
    if let g = config.gap { i.gap = g }
    if let h = config.header { i.header = h }
    if let r = config.radius { i.radius = r }
    return i
  }
}

func orNull(_ v: Any?) -> Any { v ?? NSNull() }

func log(_ s: String) {
  FileHandle.standardError.write(("[rexweb] " + s + "\n").data(using: .utf8)!)
}

enum Rex {
  static let queue = DispatchQueue(label: "rexweb.rex", attributes: .concurrent)

  /// The environment for `rex`. RexWeb is usually started from a Rex pane and
  /// inherits its REX_BLOCK, which would scope every command to that pane's
  /// session (so `rex block inspect` can't find blocks in other sessions).
  static let environment: [String: String] = ProcessInfo.processInfo.environment
    .filter { !["REX_BLOCK", "REX_SESSION", "REX_CLIENT", "REX_WINDOW"].contains($0.key) }

  /// Arguments for `rex`, run against `server` (a host label) when it isn't nil.
  static func argv(_ args: [String], server: String?) -> [String] {
    guard let server, !server.isEmpty else { return args }
    return ["-S", server] + args
  }

  @discardableResult
  static func run(_ args: [String], server: String? = nil) -> Data? {
    let args = argv(args, server: server)
    let p = Process()
    p.environment = environment
    if config.rexBin.contains("/") {
      p.executableURL = URL(fileURLWithPath: config.rexBin)
      p.arguments = args
    } else {
      p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
      p.arguments = [config.rexBin] + args
    }
    let out = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    do { try p.run() } catch { log("rex failed: \(error)"); return nil }
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return p.terminationStatus == 0 ? data : nil
  }

  static func view(_ session: String, server: String? = nil) -> [String: Any]? {
    let args = String(data: try! JSONSerialization.data(withJSONObject: ["session_id": session]), encoding: .utf8)!
    guard let data = run(["api", "call", "session.view", args], server: server) else { return nil }
    return try? JSONSerialization.jsonObject(with: data) as? [String: Any]
  }

  static func async(_ args: [String], server: String? = nil) { queue.async { run(args, server: server) } }

  static var version: String?
  static func checkVersion() {
    queue.async {
      let v = run(["version"]).map { String(decoding: $0, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines) }
      DispatchQueue.main.async { version = v }
      if v == nil { log("can't run rex at \(config.rexBin); set rex_bin in ~/.rexweb/config.json") }
    }
  }

  struct Grid { let columns, rows, cellWidth, cellHeight: Double }

  /// Whether a Rex app on this Mac shows the block, whether one owns it (Rex gives a terminal
  /// to the client the person last used it from), and its grid.
  static func size(block: String, session: String, server: String? = nil) -> (displayed: Bool, owned: Bool, grid: Grid?)? {
    guard let data = run(["block", "call", "-s", session, "-b", block, "size"], server: server),
          let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    let desired = Set(((o["desired"] as? [[String: Any]]) ?? []).compactMap { $0["client_id"] as? String })
    let owner = o["owner"] as? String ?? ""
    // Only apps on this Mac count: another Mac may be showing the block instead.
    let mine = Remotes.myApps(on: server, knowing: desired)
    let shown = mine.map { !$0.isDisjoint(with: desired) } ?? (server == nil && !desired.isEmpty)
    let owned = shown && mine?.contains(owner) == true
    func n(_ k: String) -> Double? { (o[k] as? NSNumber)?.doubleValue }
    guard let c = n("columns"), let r = n("rows"), let w = n("cell_width_px"), let h = n("cell_height_px") else { return (shown, owned, nil) }
    return (shown, owned, Grid(columns: c, rows: r, cellWidth: w, cellHeight: h))
  }

  static let labelQueue = DispatchQueue(label: "rexweb.label")
  static var pendingLabels: [String: (String, String, String?)] = [:]
  static let labelLock = NSLock()

  static func setLabel(block: String, session: String, server: String? = nil, _ label: String) {
    labelLock.lock(); pendingLabels[block] = (session, label, server); labelLock.unlock()
    labelQueue.async {
      labelLock.lock(); let next = pendingLabels.removeValue(forKey: block); labelLock.unlock()
      guard let (session, label, server) = next else { return }
      run(["block", "rename", "-s", session, block, label], server: server)
    }
  }
}

/// Browser panes in sessions on other Rex servers ("remotes", from `remotes` in
/// ~/.rexweb/config.json). A pane is drawn by the RexWeb on the Mac whose Rex app shows
/// it, so only the layout and HTTP cross the network.
///
/// - Each viewing Mac has its own port on the host, which a Link keeps reaching this app,
///   and a file there, ~/.rexweb/viewers/ID.json, with that port and this Mac's token
///   (`rexweb remote add` makes both). So a host can have a RexWeb of its own, and
///   several Macs can view it.
/// - rexweb-pane, on the host, asks each RexWeb it can reach whether its Mac owns the
///   pane (/place), registers with that one, and moves when the person changes Macs.
/// - A pane's session is looked up on the local server first, then on each remote.
/// - A remote pane's localhost URLs go through `rex -S HOST forward open`, on the
///   same port number when it's free here, so links and redirects keep working.
enum Remotes {
  static var links: [Link] = []
  static var pageForwards: [String: (process: Process, base: URL)] = [:] // "host|port" -> forward
  static let lock = NSLock()

  static var signalSources: [DispatchSourceSignal] = []

  static func start() {
    // `pkill RexWeb` (the installer, `rexweb remote`) sends SIGTERM, which skips
    // applicationWillTerminate: end the forwards here so none outlive the app.
    for sig in [SIGTERM, SIGINT, SIGHUP] {
      signal(sig, SIG_IGN)
      let src = DispatchSource.makeSignalSource(signal: sig, queue: .main)
      src.setEventHandler { stopAll(); exit(0) }
      src.resume()
      signalSources.append(src)
    }
    // A crashed RexWeb can't clean up: end its forwards, which would hold the port.
    let stale = Process()
    stale.executableURL = URL(fileURLWithPath: "/usr/bin/pkill")
    stale.arguments = ["-f", "rex .*forward (share .*--port [0-9]+ 127\\.0\\.0\\.1:\(config.port)$|open --url-only .*--port )"]
    try? stale.run(); stale.waitUntilExit()
    links = config.remotes.map(Link.init)
    links.forEach { $0.connect() }
    // The network was down while the Mac slept: don't wait out the delay.
    NSWorkspace.shared.notificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { _ in
      links.forEach { $0.retryNow() }
    }
  }

  /// Closes forwards on `host` that match. A `rex forward` process that is killed
  /// leaves its block on the server, still holding the port.
  static func closeForwards(on host: String, direction: String, listen: String) {
    guard let data = Rex.run(["forward", "ls", "--all", "--json"], server: host),
          let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let list = o["forwards"] as? [[String: Any]] else { return }
    for f in list where f["direction"] as? String == direction && f["listen"] as? String == listen {
      guard let b = f["block_id"] as? String, let s = f["session_id"] as? String else { continue }
      Rex.run(["forward", "close", "-s", s, b], server: host)
      log("closed a leftover forward on \(host) listening on \(listen)")
    }
  }

  /// A session on `host` to hold our forward blocks (they stay hidden in it).
  /// Rex can't pick one by itself once the host has several. Makes one only when the
  /// host says it has none: a failed `ls` (say, the network isn't up yet after sleep)
  /// must not, or every retry could leave another session behind. Blocks.
  static func holder(on host: String) -> String? {
    guard let data = Rex.run(["ls", "--json"], server: host),
          let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    if let first = (o["sessions"] as? [[String: Any]])?.first { return first["session_id"] as? String }
    guard let data = Rex.run(["new", "rexweb"], server: host) else { return nil }
    return String(decoding: data, as: UTF8.self).split(separator: "\n").last.map(String.init)
  }

  /// Where a pane's block lives: its session, and its server (nil for the local
  /// server, else a remote's label). Block IDs are unique across servers, and
  /// current Rex doesn't give panes REX_SESSION, so the block is what we have.
  /// Blocks; call it off the main thread. Nil when no server has the block.
  static func locate(block: String) -> (server: String?, session: String)? {
    for server in [nil] + config.remotes.map({ Optional.some($0.host) }) {
      guard let data = Rex.run(["block", "inspect", block, "--json"], server: server),
            let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
            let session = o["session_id"] as? String else { continue }
      return (server, session)
    }
    return nil
  }

  static var places: [String: (server: String?, session: String)] = [:]

  /// Whether a Rex app on this Mac shows and owns a block that may have no panel here. Blocks.
  static func place(block: String) -> (shows: Bool, owns: Bool) {
    lock.lock(); let known = places[block]; lock.unlock()
    if let known, let z = Rex.size(block: block, session: known.session, server: known.server) { return (z.displayed, z.owned) }
    let found = locate(block: block)
    lock.lock(); places[block] = found; lock.unlock()
    guard let found, let z = Rex.size(block: block, session: found.session, server: found.server) else { return (false, false) }
    return (z.displayed, z.owned)
  }

  static var apps: [String: (mine: Set<String>, all: Set<String>, at: Date)] = [:] // "" = local server

  /// IDs of the Rex apps on this Mac connected to `host` (nil: the local server). A client
  /// from another machine has a Tailscale node; on a remote, ours is the one `host` sees us
  /// as. Cached for 5s, or until a client in `knowing` isn't in the list. Blocks. Nil when
  /// the server doesn't say.
  static func myApps(on host: String?, knowing: Set<String>) -> Set<String>? {
    lock.lock(); let cached = apps[host ?? ""]; lock.unlock()
    if let cached {
      let age = Date().timeIntervalSince(cached.at)
      if age < 1 || (age < 5 && knowing.isSubset(of: cached.all)) { return cached.mine }
    }
    func json(_ args: [String]) -> [String: Any]? {
      Rex.run(args, server: host).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }
    }
    let me = host == nil ? nil : (json(["api", "call", "server.whoami"])?["principal"] as? [String: Any])?["node"] as? String
    guard host == nil || me != nil,
          let clients = json(["api", "call", "client.list"])?["clients"] as? [[String: Any]] else { return cached?.mine }
    let mine = clients.filter {
      ($0["info"] as? [String: Any])?["kind"] as? String == "app" && ($0["principal"] as? [String: Any])?["node"] as? String == me
    }
    func ids(_ list: [[String: Any]]) -> Set<String> { Set(list.compactMap { $0["client_id"] as? String }) }
    lock.lock(); apps[host ?? ""] = (ids(mine), ids(clients), Date()); lock.unlock()
    return ids(mine)
  }

  static func isLoopback(_ url: URL) -> Bool {
    guard let h = url.host?.lowercased() else { return false }
    return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "[::1]"
  }

  /// Rewrites a localhost URL on `host` to one that reaches it from here. Blocks.
  static func localURL(_ url: URL, on host: String) -> URL {
    guard isLoopback(url), let scheme = url.scheme, ["http", "https"].contains(scheme) else { return url }
    let port = url.port ?? (scheme == "https" ? 443 : 80)
    let key = "\(host)|\(port)"
    lock.lock(); let existing = pageForwards[key]; lock.unlock()
    let base: URL
    if let existing, existing.process.isRunning { base = existing.base }
    else {
      // Same port number first, so absolute links and redirects stay valid.
      guard let made = openForward(host: host, port: port, listen: port) ?? openForward(host: host, port: port, listen: 0)
      else { log("can't forward \(host):\(port)"); return url }
      lock.lock(); pageForwards[key] = made; lock.unlock()
      base = made.base
    }
    var c = URLComponents(url: url, resolvingAgainstBaseURL: false)
    c?.host = base.host
    c?.port = base.port
    return c?.url ?? url
  }

  /// The reverse of localURL: what a page's URL here is called on `host`, for the pane
  /// and agents there.
  static func hostURL(_ url: URL, on host: String) -> URL {
    guard isLoopback(url), let port = url.port else { return url }
    lock.lock()
    let key = pageForwards.first { $0.key.hasPrefix("\(host)|") && $0.value.base.port == port }?.key
    lock.unlock()
    guard let key, let there = Int(key.split(separator: "|").last ?? ""), there != port else { return url }
    var c = URLComponents(url: url, resolvingAgainstBaseURL: false)
    c?.port = there
    return c?.url ?? url
  }

  static func openForward(host: String, port: Int, listen: Int) -> (process: Process, base: URL)? {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: config.rexBin)
    p.environment = Rex.environment
    p.arguments = Rex.argv(["forward", "open", "--url-only"] + (holder(on: host).map { ["-s", $0] } ?? [])
                           + ["--port", String(listen), "http://localhost:\(port)/"], server: host)
    let out = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    // The forward prints the URL it listens on, then keeps running.
    var line = Data()
    let got = DispatchSemaphore(value: 0)
    let lineLock = NSLock()
    out.fileHandleForReading.readabilityHandler = { h in
      let d = h.availableData
      lineLock.lock(); defer { lineLock.unlock() }
      if d.isEmpty { h.readabilityHandler = nil; got.signal(); return }
      line.append(d)
      if line.contains(10) { h.readabilityHandler = nil; got.signal() }
    }
    p.terminationHandler = { _ in got.signal() }
    do { try p.run() } catch { return nil }
    _ = got.wait(timeout: .now() + 10)
    lineLock.lock(); let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines); lineLock.unlock()
    p.terminationHandler = nil
    guard p.isRunning, let u = URL(string: text.components(separatedBy: "\n").first ?? ""), u.port != nil else {
      if p.isRunning { p.terminate() }
      return nil
    }
    log("forwarding \(host):\(port) at \(u.host ?? ""):\(u.port ?? 0)")
    return (p, u)
  }

  static func stopAll() {
    lock.lock()
    let pages = pageForwards
    let all = pages.values.map(\.process) + links.compactMap(\.process)
    lock.unlock()
    for p in all where p.isRunning { p.terminationHandler = nil; p.terminate() }
    // and their blocks on the servers, which outlive the processes
    let group = DispatchGroup()
    for l in links {
      l.stopped = true
      group.enter(); Rex.queue.async { closeForwards(on: l.remote.host, direction: "remote", listen: "127.0.0.1:\(l.remote.port)"); group.leave() }
    }
    for (key, f) in pages {
      let host = String(key.split(separator: "|").first ?? "")
      guard let port = f.base.port else { continue }
      group.enter(); Rex.queue.async { closeForwards(on: host, direction: "local", listen: "127.0.0.1:\(port)"); group.leave() }
    }
    _ = group.wait(timeout: .now() + 5)
  }
}

/// Waits between tries at something on another machine: 3s, then twice as long each
/// time, up to a minute. A try that lasted a minute starts over at 3s.
struct Backoff {
  private var delay = 3.0
  mutating func next(after ran: TimeInterval) -> TimeInterval {
    if ran >= 60 { delay = 3 }
    defer { delay = min(60, delay * 2) }
    return delay
  }
  mutating func reset() { delay = 3 }
}

/// Keeps one remote's port reaching this app with `rex -S HOST forward share`, and
/// knows whether it does and why not (`rexweb doctor` shows it). Main thread only.
final class Link {
  enum State: String { case connecting, connected, failed }

  let remote: Remote
  private(set) var state = State.connecting
  private(set) var detail = ""
  private(set) var process: Process?
  var stopped = false
  private var backoff = Backoff()
  private var trying = false
  private var retry: DispatchWorkItem?

  init(_ remote: Remote) { self.remote = remote }

  func connect() {
    guard !stopped, !trying else { return }
    trying = true
    retry?.cancel(); retry = nil
    let remote = remote
    Rex.queue.async {
      Remotes.closeForwards(on: remote.host, direction: "remote", listen: "127.0.0.1:\(remote.port)")
      let session = Remotes.holder(on: remote.host)
      DispatchQueue.main.async {
        guard let session else { return self.ended("can't reach Rex on \(remote.host)", ran: 0) }
        self.run(session)
      }
    }
  }

  /// Try again without waiting, if it's waiting.
  func retryNow() {
    backoff.reset()
    if retry != nil { connect() }
  }

  private func run(_ session: String) {
    guard !stopped else { return }
    let p = Process(), out = Pipe(), err = Pipe(), started = Date()
    p.executableURL = URL(fileURLWithPath: config.rexBin)
    p.environment = Rex.environment
    p.arguments = Rex.argv(["forward", "share", "-s", session, "--port", String(remote.port), "127.0.0.1:\(config.port)"], server: remote.host)
    p.standardOutput = out
    p.standardError = err
    // It prints where it listens once it does, then keeps running.
    out.fileHandleForReading.readabilityHandler = { h in
      if h.availableData.isEmpty { h.readabilityHandler = nil; return }
      DispatchQueue.main.async {
        guard self.process === p, self.state != .connected else { return }
        self.state = .connected
        self.detail = ""
        log("\(self.remote.host) reaches this RexWeb on its port \(self.remote.port)")
      }
    }
    p.terminationHandler = { _ in
      out.fileHandleForReading.readabilityHandler = nil
      let said = String(decoding: err.fileHandleForReading.availableData, as: UTF8.self)
        .split(separator: "\n").last.map(String.init) ?? "the forward ended"
      DispatchQueue.main.async {
        guard self.process === p else { return }
        self.process = nil
        self.ended(said.contains("address already in use") ? "port \(self.remote.port) there is taken" : said, ran: Date().timeIntervalSince(started))
      }
    }
    do { try p.run(); process = p } catch { ended(error.localizedDescription, ran: 0) }
  }

  private func ended(_ why: String, ran: TimeInterval) {
    trying = false
    guard !stopped else { return }
    if state != .failed || detail != why { log("\(remote.host) can't reach this RexWeb: \(why)") }
    state = .failed
    detail = why
    let again = DispatchWorkItem { self.connect() }
    retry = again
    DispatchQueue.main.asyncAfter(deadline: .now() + backoff.next(after: ran), execute: again)
  }
}

final class OverlayWindow: NSWindow {
  override var canBecomeKey: Bool { true }
  override var canBecomeMain: Bool { true }
}

// `rexweb record`: snapshots of one pane's page at a steady rate, as JPEG
// frames with their times. `rexweb record stop` turns them into a video with
// ffmpeg. Snapshots come from WebKit, so no screen recording permission is
// needed, and they include the action outlines but not the mouse pointer.
final class Recorder {
  let dir: URL
  let fps: Double
  let maxSeconds: Double
  let started = Date()
  var frames: [(file: String, at: Double)] = []
  var timer: Timer?
  var busy = false
  var stoppedBecause: String?
  static let maxWidth: CGFloat = 1280
  let io = DispatchQueue(label: "rexweb.recorder")

  init(pane: String, fps: Double, maxSeconds: Double) throws {
    dir = FileManager.default.temporaryDirectory.appendingPathComponent("rexweb-rec-\(pane.suffix(6))-\(Int(Date().timeIntervalSince1970))")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    self.fps = fps
    self.maxSeconds = maxSeconds
  }

  func start(_ web: WKWebView) {
    tick(web)
    timer = Timer.scheduledTimer(withTimeInterval: 1 / fps, repeats: true) { [weak self, weak web] _ in
      guard let self, let web else { return }
      if Date().timeIntervalSince(self.started) >= self.maxSeconds { self.stop("reached the \(Int(self.maxSeconds))s limit"); return }
      self.tick(web)
    }
  }

  func tick(_ web: WKWebView) {
    if busy || web.bounds.width < 2 || web.bounds.height < 2 { return }
    busy = true
    let conf = WKSnapshotConfiguration()
    if web.bounds.width * (web.window?.backingScaleFactor ?? 2) > Recorder.maxWidth {
      conf.snapshotWidth = NSNumber(value: Double(Recorder.maxWidth / (web.window?.backingScaleFactor ?? 2)))
    }
    let at = Date().timeIntervalSince(started)
    web.takeSnapshot(with: conf) { [weak self] img, _ in
      guard let self else { return }
      guard let img, let cg = img.cgImage(forProposedRect: nil, context: nil, hints: nil) else { self.busy = false; return }
      let n = self.frames.count
      let file = self.dir.appendingPathComponent(String(format: "f%06d.jpg", n)).path
      self.frames.append((file, at))
      self.io.async {
        let rep = NSBitmapImageRep(cgImage: cg)
        if let data = rep.representation(using: .jpeg, properties: [.compressionFactor: 0.85]) {
          try? data.write(to: URL(fileURLWithPath: file))
        }
        DispatchQueue.main.async { self.busy = false }
      }
    }
  }

  func stop(_ why: String? = nil) {
    timer?.invalidate()
    timer = nil
    if stoppedBecause == nil { stoppedBecause = why ?? "stopped" }
  }

  // ffmpeg concat list: each frame shown until the next one was taken
  func finish(_ done: @escaping ([String: Any]) -> Void) {
    stop()
    let end = Date().timeIntervalSince(started)
    io.async {
      var lines = ["ffconcat version 1.0"]
      let kept = self.frames.filter { FileManager.default.fileExists(atPath: $0.file) }
      for (i, f) in kept.enumerated() {
        let next = i + 1 < kept.count ? kept[i + 1].at : max(f.at + 1 / self.fps, min(end, self.maxSeconds))
        lines.append("file '\(f.file)'")
        lines.append(String(format: "duration %.3f", max(0.001, next - f.at)))
      }
      if let last = kept.last { lines.append("file '\(last.file)'") }
      let list = self.dir.appendingPathComponent("frames.txt")
      try? lines.joined(separator: "\n").appending("\n").write(to: list, atomically: true, encoding: .utf8)
      var size: [String: Any] = [:]
      if let first = kept.first, let img = NSImage(contentsOfFile: first.file),
         let rep = img.representations.first {
        size = ["width": rep.pixelsWide, "height": rep.pixelsHigh]
      }
      DispatchQueue.main.async {
        done(["dir": self.dir.path, "list": list.path, "frames": kept.count, "seconds": (min(end, self.maxSeconds) * 10).rounded() / 10,
              "stopped": self.stoppedBecause ?? "stopped"].merging(size) { a, _ in a })
      }
    }
  }
}

// Receives JS.capture's messages. Separate from Panel because the user content
// controller holds its handlers strongly.
final class LogSink: NSObject, WKScriptMessageHandler {
  weak var panel: Panel?
  func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
    guard var e = message.body as? [String: Any] else { return }
    if message.name == "rexwebPick" {
      // only from the top page of a loopback or file URL, where RexWeb installs React Grab
      let origin = message.frameInfo.securityOrigin
      let local = origin.protocol == "file" || ["localhost", "127.0.0.1", "::1", "[::1]"].contains(origin.host)
        || origin.host.hasSuffix(".localhost")
      guard message.frameInfo.isMainFrame, local, let panel else { return }
      if e["kind"] as? String == "pick" { App.shared.addPick(e, from: panel) }
      if e["kind"] as? String == "notes" { App.shared.addNotes(e, from: panel) }
      return
    }
    if !message.frameInfo.isMainFrame, e["frame"] == nil { e["frame"] = message.frameInfo.request.url?.absoluteString }
    panel?.record(e)
  }
}

// Notes sent from a page: the text that goes to the agent, and which pane
// that is. Text only goes to a pane whose foreground program is a coding
// agent right now, never to a shell, and never without -b.
enum Notes {
  static func message(_ picks: [[String: Any]], url: String, screenshots: Bool) -> String {
    let seqs = picks.compactMap { $0["seq"] as? Int }
    let range = seqs.count > 1 ? "#\(seqs.first!)–#\(seqs.last!)" : seqs.first.map { "#\($0)" } ?? ""
    var lines = ["Notes from the browser pane on \(url) (rexweb picks \(range)):"]
    for (i, e) in picks.enumerated() {
      let comment = (e["comment"] as? String ?? "").split(separator: "\n", omittingEmptySubsequences: false)
      lines.append("\(i + 1). " + comment.joined(separator: "\n   "))
      let at = [(e["component"] as? String).map { "<\($0)>" }, e["source"] as? String, (e["selectors"] as? [String])?.first]
        .compactMap { $0 }.joined(separator: "  ")
      if !at.isEmpty { lines.append("   at: \(at)") }
      if screenshots, let f = e["screenshot"] as? String { lines.append("   screenshot: \(f)") }
    }
    return lines.joined(separator: "\n")
  }

  /// Is a coding agent the foreground program of `block`? Runs `rex`; call off the main thread.
  static func runsAgent(_ block: String, server: String?) -> Bool {
    guard let data = Rex.run(["block", "call", "-b", block, "process"], server: server),
          let r = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let fg = r["foreground"] as? [String: Any] else { return false }
    return ["path", "argv0", "invoked_path", "name"].contains { k in
      (fg[k] as? String)?.range(of: #"(^|/)(claude|codex)([/._-]|$)"#, options: [.regularExpression, .caseInsensitive]) != nil
    }
  }

  /// The pane to send notes to: the one `rexweb annotate` named, else the only
  /// agent pane in the browser pane's session. nil block: why there's none.
  static func findAgent(explicit: String?, session: String, server: String?, excluding own: String) -> (block: String?, reason: String) {
    if let b = explicit, !b.isEmpty {
      guard !b.hasPrefix("-") else { return (nil, "\(b) isn't a pane") }
      return runsAgent(b, server: server) ? (b, "") : (nil, "pane \(b.suffix(6)) isn't running Claude or Codex now")
    }
    guard let data = Rex.run(["block", "ls", "-s", session, "--json", "--short=false"], server: server),
          let r = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let blocks = r["blocks"] as? [[String: Any]] else { return (nil, "couldn't list the panes in this tab") }
    let ids = blocks.compactMap { $0["block_id"] as? String }.filter { !$0.isEmpty && $0 != own }
    let agents = ids.filter { runsAgent($0, server: server) }
    switch agents.count {
    case 1: return (agents[0], "")
    case 0: return (nil, "no pane in this tab is running Claude or Codex")
    default: return (nil, "\(agents.count) panes in this tab run an agent; run \"rexweb annotate\" from the one that should get them")
    }
  }
}

final class Panel: NSObject, WKNavigationDelegate, WKUIDelegate, NSTextFieldDelegate {
  let id: String
  let session: String
  let server: String? // nil: the local Rex server; else a remote's host label
  let window: OverlayWindow
  let web: WKWebView
  let bar = NSView()
  let urlField = NSTextField()
  let backButton = NSButton()
  let forwardButton = NSButton()
  let reloadButton = NSButton()
  var loadWaiters: [(String?) -> Void] = []
  var lastError: String?
  var requested: URL?
  var lastLabel = ""
  var visible = false
  var lastFrame = NSRect.zero
  var layoutKey = ""
  var settleUntil = Date.distantPast
  var lastActive = Date()
  var focusedInRex = false
  var pendingFocus = false
  var focusURLWhenShown = false
  // what `rexweb console` and `rexweb network` read: newest last, capped
  var consoleLog: [[String: Any]] = []
  var networkLog: [[String: Any]] = []
  var logSeq = 0
  var muteScriptErrorUntil = Date.distantPast
  var userZoom: CGFloat = 1 // Cmd-plus and Cmd-minus
  var recorder: Recorder?
  // `rexweb viewport`: a fixed page width (and maybe height) in CSS pixels.
  // Narrower than the pane: centered. Wider: zoomed out to fit.
  var viewport: (width: CGFloat, height: CGFloat?)?
  // the agent's pane that notes sent from this page go to (`rexweb annotate`)
  var agent: String?
  let logSink = LogSink()

  static let barHeight: CGFloat = 30
  static let logCap = 1000
  static let store = WKWebsiteDataStore(forIdentifier: UUID(uuidString: "6F1C0D2A-9C3B-4E55-9B7A-5E3B0AEB0001")!)

  init(id: String, session: String, server: String? = nil) {
    self.id = id
    self.session = session
    self.server = server
    let conf = WKWebViewConfiguration()
    conf.websiteDataStore = Panel.store
    conf.applicationNameForUserAgent = "Version/26.4 Safari/605.1.15"
    conf.preferences.isElementFullscreenEnabled = true
    conf.allowsAirPlayForMediaPlayback = true
    conf.userContentController.addUserScript(WKUserScript(source: JS.capture, injectionTime: .atDocumentStart,
                                                          forMainFrameOnly: false, in: .page))
    conf.userContentController.add(logSink, contentWorld: .page, name: "rexwebLog")
    if let grab = JS.grab {
      conf.userContentController.addUserScript(WKUserScript(source: grab, injectionTime: .atDocumentStart,
                                                            forMainFrameOnly: true, in: .page))
      conf.userContentController.add(logSink, contentWorld: .page, name: "rexwebPick")
    }
    web = WKWebView(frame: .zero, configuration: conf)
    window = OverlayWindow(contentRect: NSRect(x: 0, y: 0, width: 400, height: 300),
                           styleMask: [.borderless], backing: .buffered, defer: false)
    super.init()
    logSink.panel = self

    window.isReleasedWhenClosed = false
    window.hasShadow = false
    window.backgroundColor = .clear
    window.isOpaque = false
    window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

    let root = NSView()
    root.wantsLayer = true
    root.layer?.cornerRadius = 10
    root.layer?.maskedCorners = [.layerMinXMinYCorner, .layerMaxXMinYCorner]
    root.layer?.masksToBounds = true
    root.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor
    window.contentView = root

    web.navigationDelegate = self
    web.uiDelegate = self
    web.isInspectable = true
    web.allowsBackForwardNavigationGestures = true
    web.allowsMagnification = true

    for (b, sym, tip, sel) in [(backButton, "chevron.left", "Back", #selector(goBack)),
                               (forwardButton, "chevron.right", "Forward", #selector(goForward)),
                               (reloadButton, "arrow.clockwise", "Reload", #selector(reload))] {
      b.image = NSImage(systemSymbolName: sym, accessibilityDescription: tip)
      b.bezelStyle = .accessoryBarAction
      b.isBordered = false
      b.toolTip = tip
      b.target = self
      b.action = sel
      bar.addSubview(b)
    }
    urlField.placeholderString = "Search or enter address"
    urlField.font = .systemFont(ofSize: 12)
    urlField.bezelStyle = .roundedBezel
    urlField.focusRingType = .none
    urlField.lineBreakMode = .byTruncatingTail
    urlField.usesSingleLineMode = true
    urlField.delegate = self
    urlField.target = self
    urlField.action = #selector(submitURL)
    bar.addSubview(urlField)

    root.addSubview(bar)
    root.addSubview(web)
    layout()
    NotificationCenter.default.addObserver(forName: NSWindow.didResizeNotification, object: window, queue: .main) { [weak self] _ in
      self?.layout()
    }
    NotificationCenter.default.addObserver(forName: NSWindow.didBecomeKeyNotification, object: window, queue: .main) { [weak self] _ in
      guard let self else { return }
      self.lastActive = Date()
      Rex.async(["focus", "-s", self.session, self.id], server: self.server)
    }
    web.addObserver(self, forKeyPath: "title", options: .new, context: nil)
    web.addObserver(self, forKeyPath: "URL", options: .new, context: nil)
    web.addObserver(self, forKeyPath: "canGoBack", options: .new, context: nil)
    web.addObserver(self, forKeyPath: "canGoForward", options: .new, context: nil)
    updateChrome()
  }

  func layout() {
    guard let root = window.contentView else { return }
    let b = root.bounds
    let h = Panel.barHeight
    bar.frame = NSRect(x: 0, y: b.height - h, width: b.width, height: h)
    backButton.frame = NSRect(x: 6, y: 4, width: 24, height: 22)
    forwardButton.frame = NSRect(x: 30, y: 4, width: 24, height: 22)
    reloadButton.frame = NSRect(x: 54, y: 4, width: 24, height: 22)
    urlField.frame = NSRect(x: 84, y: 4, width: max(40, b.width - 92), height: 22)
    let availW = b.width, availH = max(0, b.height - h)
    guard let vp = viewport else {
      if web.pageZoom != userZoom { web.pageZoom = userZoom }
      web.frame = NSRect(x: 0, y: 0, width: availW, height: availH)
      return
    }
    // zoom out to fit both sides. The frame is whole points, so pick the zoom
    // from a whole-point width: then the page's CSS width is exact.
    var fit = min(1, availW / vp.width)
    if let vh = vp.height { fit = min(fit, availH / vh) }
    let w = fit >= 1 ? vp.width : max(1, (vp.width * fit).rounded(.down))
    let zoom = fit >= 1 ? 1 : w / (vp.width + 0.01)
    if web.pageZoom != zoom { web.pageZoom = zoom }
    let ht = min(availH, vp.height.map { ($0 * zoom).rounded(.up) } ?? availH)
    web.frame = NSRect(x: ((availW - w) / 2).rounded(), y: availH - ht, width: w, height: ht)
  }

  override func observeValue(forKeyPath keyPath: String?, of object: Any?, change: [NSKeyValueChangeKey: Any]?, context: UnsafeMutableRawPointer?) {
    updateChrome()
  }

  func updateChrome() {
    backButton.isEnabled = web.canGoBack
    forwardButton.isEnabled = web.canGoForward
    if window.firstResponder != urlField.currentEditor() {
      urlField.stringValue = web.url?.absoluteString ?? ""
    }
    guard let title = (web.title?.isEmpty == false ? web.title : web.url?.host), !title.isEmpty else { return }
    let label = String(title.prefix(80))
    if label != lastLabel {
      lastLabel = label
      Rex.setLabel(block: id, session: session, server: server, label)
    }
  }

  /// The page's URL as the pane's own machine knows it.
  var url: String {
    guard let u = web.url else { return "" }
    return (server.map { Remotes.hostURL(u, on: $0) } ?? u).absoluteString
  }

  func info() -> [String: Any] {
    ["id": id, "session": session, "server": orNull(server), "url": url, "title": web.title ?? "",
     "last_active": lastActive.timeIntervalSince1970,
     "loading": web.isLoading, "visible": visible, "error": orNull(lastError),
     "viewport": viewport.map { v in v.height.map { "\(Int(v.width))x\(Int($0))" } ?? "\(Int(v.width))" } ?? NSNull(),
     "appearance": web.appearance.map { $0.name == .darkAqua ? "dark" : "light" } ?? "auto"]
  }

  static func normalize(_ raw: String) -> URL? {
    let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if s.isEmpty { return nil }
    if s.contains("://") || s.hasPrefix("about:") || s.hasPrefix("data:") { return URL(string: s) }
    if s.hasPrefix("localhost") || s.hasPrefix("127.") || s.hasPrefix("[::1]") || s.range(of: #"^\d+$"#, options: .regularExpression) != nil {
      let hostPort = s.range(of: #"^\d+$"#, options: .regularExpression) != nil ? "localhost:\(s)" : s
      return URL(string: "http://" + hostPort)
    }
    if !s.contains(" ") && s.contains(".") { return URL(string: "https://" + s) }
    let q = s.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed.subtracting(CharacterSet(charactersIn: "&+=?#"))) ?? s
    return URL(string: config.searchURL.replacingOccurrences(of: "%s", with: q))
  }

  func load(_ raw: String, done: ((String?) -> Void)? = nil) {
    guard let url = Panel.normalize(raw) else { done?("bad url"); return }
    requested = url
    if let done { loadWaiters.append(done) }
    if url.isFileURL {
      web.loadFileURL(url, allowingReadAccessTo: URL(fileURLWithPath: "/"))
    } else if let server, Remotes.isLoopback(url) {
      // localhost means the remote machine: reach it through a Rex forward
      Rex.queue.async {
        let local = Remotes.localURL(url, on: server)
        DispatchQueue.main.async {
          self.requested = local
          self.web.load(URLRequest(url: local))
        }
      }
    } else {
      web.load(URLRequest(url: url))
    }
  }

  var refusedError: String? {
    guard let req = requested, req.scheme != "about", web.url == nil || web.url?.absoluteString == "about:blank" else { return nil }
    return "WebKit didn't load \(req.absoluteString). Its port may be one WebKit blocks"
  }

  func waitForLoad(_ done: @escaping (String?) -> Void) {
    if !web.isLoading { done(lastError ?? refusedError); return }
    loadWaiters.append(done)
  }

  func finishWaiters(_ err: String?) {
    let w = loadWaiters
    loadWaiters = []
    w.forEach { $0(err) }
  }

  @objc func goBack() { web.goBack() }
  @objc func goForward() { web.goForward() }
  @objc func reload() { web.reload() }
  @objc func submitURL() {
    load(urlField.stringValue)
    window.makeFirstResponder(web)
  }

  func focusURL() {
    window.makeFirstResponder(urlField)
    urlField.currentEditor()?.selectAll(nil)
  }

  func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) { lastError = nil }
  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { lastError = nil; finishWaiters(nil); updateChrome() }
  func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) { failed(error) }
  func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) { failed(error) }
  func webView(_ webView: WKWebView, didCommit navigation: WKNavigation!) {
    record(["kind": "console", "level": "nav", "text": "navigated to \(webView.url?.absoluteString ?? "")"])
  }

  func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
    record(["kind": "console", "level": "error", "text": "the page's WebKit process ended (crashed or used too much memory); reload to recover"])
    finishWaiters("the page's WebKit process ended")
  }

  // Documents and frames: the HTTP status, which page scripts can't see.
  func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse,
               decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
    if let r = navigationResponse.response as? HTTPURLResponse {
      record(["kind": "network", "type": navigationResponse.isForMainFrame ? "document" : "frame",
              "url": r.url?.absoluteString ?? "", "status": r.statusCode])
    }
    // WebKit's own default when this method isn't implemented
    decisionHandler(navigationResponse.canShowMIMEType ? .allow : .cancel)
  }

  func failed(_ error: Error) {
    let e = error as NSError
    if e.domain == NSURLErrorDomain && e.code == NSURLErrorCancelled { return }
    lastError = e.localizedDescription
    let url = (e.userInfo[NSURLErrorFailingURLStringErrorKey] as? String) ?? requested?.absoluteString ?? ""
    record(["kind": "network", "type": "document", "url": url, "error": e.localizedDescription])
    finishWaiters(lastError)
  }

  // Adds an entry to the console or network log. Entries from page scripts
  // arrive through LogSink; keep only known keys, of plain types, clipped.
  func record(_ raw: [String: Any]) {
    let strings: [String: Int] = ["kind": 16, "level": 16, "text": 2000, "source": 500, "stack": 4000, "frame": 500,
                                  "type": 16, "method": 16, "url": 2000, "error": 500, "body": 1000]
    var e: [String: Any] = [:]
    for (k, v) in raw {
      if let n = strings[k], let s = v as? String { e[k] = s.count > n ? String(s.prefix(n)) + "…" : s }
      else if ["status", "ms"].contains(k), let n = v as? NSNumber { e[k] = n.intValue }
      else if k == "opaque", let b = v as? Bool { e[k] = b }
    }
    guard let kind = e["kind"] as? String, kind == "console" || kind == "network" else { return }
    if Date() < muteScriptErrorUntil, e["text"] as? String == "Uncaught Script error.", e["source"] == nil { return }
    logSeq += 1
    e["seq"] = logSeq
    e["time"] = Int(Date().timeIntervalSince1970 * 1000)
    if kind == "console" {
      consoleLog.append(e)
      if consoleLog.count > Panel.logCap { consoleLog.removeFirst(consoleLog.count - Panel.logCap) }
    } else {
      networkLog.append(e)
      if networkLog.count > Panel.logCap { networkLog.removeFirst(networkLog.count - Panel.logCap) }
    }
  }

  static func isFailure(_ e: [String: Any]) -> Bool {
    e["error"] != nil || ((e["status"] as? Int) ?? 0) >= 400
  }

  var popups: [Popup] = []

  func webView(_ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
               for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures) -> WKWebView? {
    let isPopup = windowFeatures.width != nil || windowFeatures.height != nil || navigationAction.navigationType == .other
    if !isPopup {
      if let url = navigationAction.request.url { webView.load(URLRequest(url: url)) }
      return nil
    }
    let popup = Popup(configuration: configuration, features: windowFeatures, parent: window)
    popup.onClose = { [weak self, weak popup] in self?.popups.removeAll { $0 === popup } }
    popups.append(popup)
    return popup.web
  }

  func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction,
               decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
    if navigationAction.modifierFlags.contains(.command), let url = navigationAction.request.url,
       navigationAction.navigationType == .linkActivated {
      App.shared.openPane(beside: id, session: session, server: server, url: url.absoluteString)
      decisionHandler(.cancel)
      return
    }
    decisionHandler(.allow)
  }

  func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
               initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
    let a = NSAlert(); a.messageText = message; a.beginSheetModal(for: window) { _ in completionHandler() }
  }

  func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
               initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
    let a = NSAlert(); a.messageText = message; a.addButton(withTitle: "OK"); a.addButton(withTitle: "Cancel")
    a.beginSheetModal(for: window) { completionHandler($0 == .alertFirstButtonReturn) }
  }

  func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
               initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
    let p = NSOpenPanel(); p.allowsMultipleSelection = parameters.allowsMultipleSelection
    p.canChooseDirectories = parameters.allowsDirectories
    p.beginSheetModal(for: window) { completionHandler($0 == .OK ? p.urls : nil) }
  }

  func close() {
    popups.forEach { $0.window.close() }
    popups = []
    finishWaiters("closed")
    recorder?.stop("the pane closed")
    web.configuration.userContentController.removeAllScriptMessageHandlers()
    for k in ["title", "URL", "canGoBack", "canGoForward"] { web.removeObserver(self, forKeyPath: k) }
    window.orderOut(nil)
    window.close()
  }
}

final class Popup: NSObject, WKUIDelegate, WKNavigationDelegate, NSWindowDelegate {
  let web: WKWebView
  let window: NSWindow
  var onClose: (() -> Void)?

  init(configuration: WKWebViewConfiguration, features: WKWindowFeatures, parent: NSWindow) {
    let w = CGFloat(features.width?.doubleValue ?? 520), h = CGFloat(features.height?.doubleValue ?? 680)
    web = WKWebView(frame: NSRect(x: 0, y: 0, width: w, height: h), configuration: configuration)
    window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: w, height: h),
                      styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
    super.init()
    window.isReleasedWhenClosed = false
    window.contentView = web
    window.delegate = self
    web.uiDelegate = self
    web.navigationDelegate = self
    web.isInspectable = true
    let pf = parent.frame
    window.setFrameOrigin(NSPoint(x: pf.midX - w / 2, y: pf.midY - h / 2))
    window.level = .floating
    window.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }

  func webViewDidClose(_ webView: WKWebView) { window.close() }
  func windowWillClose(_ n: Notification) { onClose?() }
  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) { window.title = webView.title ?? "" }
}

enum ChromeCookies {
  static let root = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/Google/Chrome")

  static func database(profile: String?) throws -> URL {
    let fm = FileManager.default
    let profiles = profile.map { [$0] } ?? ((try? fm.contentsOfDirectory(atPath: root.path)) ?? [])
    var found: [(URL, Date)] = []
    for p in profiles {
      for name in ["Network/Cookies", "Cookies"] {
        let u = root.appendingPathComponent(p).appendingPathComponent(name)
        if let a = try? fm.attributesOfItem(atPath: u.path), let d = a[.modificationDate] as? Date { found.append((u, d)) }
      }
    }
    guard let newest = found.max(by: { $0.1 < $1.1 }) else {
      throw NSError(domain: "rexweb", code: 1, userInfo: [NSLocalizedDescriptionKey: "no Chrome cookies database found"])
    }
    return newest.0
  }

  static func key() throws -> Data {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/security")
    p.arguments = ["find-generic-password", "-a", "Chrome", "-s", "Chrome Safe Storage", "-w"]
    let out = Pipe(); p.standardOutput = out; p.standardError = FileHandle.nullDevice
    try p.run(); p.waitUntilExit()
    let secret = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
      .trimmingCharacters(in: .whitespacesAndNewlines)
    guard p.terminationStatus == 0, !secret.isEmpty else {
      throw NSError(domain: "rexweb", code: 2, userInfo: [NSLocalizedDescriptionKey: "couldn't read Chrome Safe Storage from the Keychain"])
    }
    var derived = Data(count: 16)
    let salt = Array("saltysalt".utf8)
    _ = derived.withUnsafeMutableBytes { d in
      CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), secret, secret.utf8.count, salt, salt.count,
                           CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 1003, d.bindMemory(to: UInt8.self).baseAddress, 16)
    }
    return derived
  }

  static func decrypt(_ blob: Data, key: Data, integrityPrefix: Bool) -> String? {
    guard blob.count > 3, let tag = String(data: blob.prefix(3), encoding: .ascii), tag == "v10" || tag == "v20" else { return nil }
    let cipher = blob.dropFirst(3)
    var out = Data(count: cipher.count + kCCBlockSizeAES128)
    var moved = 0
    let iv = [UInt8](repeating: 0x20, count: 16)
    let outCount = out.count
    let status = out.withUnsafeMutableBytes { o in
      cipher.withUnsafeBytes { c in
        key.withUnsafeBytes { k in
          CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                  k.baseAddress, key.count, iv, c.baseAddress, cipher.count, o.baseAddress, outCount, &moved)
        }
      }
    }
    guard status == kCCSuccess else { return nil }
    var plain = out.prefix(moved)
    if integrityPrefix { plain = plain.dropFirst(32) }
    return String(data: plain, encoding: .utf8)
  }

  static func read(profile: String?, domains: [String]) throws -> (cookies: [HTTPCookie], skipped: Int) {
    let src = try database(profile: profile)
    let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("rexweb-cookies-\(UUID().uuidString)")
    try FileManager.default.copyItem(at: src, to: tmp)
    defer { try? FileManager.default.removeItem(at: tmp) }
    var db: OpaquePointer?
    guard sqlite3_open_v2(tmp.path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else {
      throw NSError(domain: "rexweb", code: 3, userInfo: [NSLocalizedDescriptionKey: "couldn't open Chrome's cookies database"])
    }
    defer { sqlite3_close(db) }
    func query(_ sql: String, _ row: (OpaquePointer) -> Void) {
      var st: OpaquePointer?
      guard sqlite3_prepare_v2(db, sql, -1, &st, nil) == SQLITE_OK, let st else { return }
      while sqlite3_step(st) == SQLITE_ROW { row(st) }
      sqlite3_finalize(st)
    }
    var version = 0
    query("SELECT value FROM meta WHERE key = 'version'") { version = Int(String(cString: sqlite3_column_text($0, 0))) ?? 0 }
    let k = try key()
    let now = Date()
    var cookies: [HTTPCookie] = []
    var skipped = 0
    let wanted = domains.map { $0.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) }
    query("SELECT host_key, name, path, is_secure, is_httponly, expires_utc, encrypted_value, samesite FROM cookies") { st in
      let host = String(cString: sqlite3_column_text(st, 0))
      let bare = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
      if !wanted.isEmpty && !wanted.contains(where: { bare == $0 || bare.hasSuffix("." + $0) }) { return }
      let len = Int(sqlite3_column_bytes(st, 6))
      guard len > 0, let ptr = sqlite3_column_blob(st, 6) else { return }
      guard let value = decrypt(Data(bytes: ptr, count: len), key: k, integrityPrefix: version >= 24) else { skipped += 1; return }
      let expiresUTC = sqlite3_column_int64(st, 5)
      var props: [HTTPCookiePropertyKey: Any] = [
        .domain: host, .name: String(cString: sqlite3_column_text(st, 1)), .value: value,
        .path: { let p = String(cString: sqlite3_column_text(st, 2)); return p.isEmpty ? "/" : p }(),
      ]
      if expiresUTC > 0 {
        let expires = Date(timeIntervalSince1970: Double(expiresUTC - 11_644_473_600_000_000) / 1e6)
        if expires < now { return }
        props[.expires] = expires
      }
      if sqlite3_column_int(st, 3) == 1 { props[.secure] = "TRUE" }
      if sqlite3_column_int(st, 4) == 1 { props[HTTPCookiePropertyKey("HttpOnly")] = "TRUE" }
      switch sqlite3_column_int(st, 7) {
      case 0: props[.sameSitePolicy] = "none"
      case 1: props[.sameSitePolicy] = HTTPCookieStringPolicy.sameSiteLax.rawValue
      case 2: props[.sameSitePolicy] = HTTPCookieStringPolicy.sameSiteStrict.rawValue
      default: break
      }
      if let c = HTTPCookie(properties: props) { cookies.append(c) }
    }
    return (cookies, skipped)
  }
}

struct RexWindow { let number: Int; let name: String; let bounds: CGRect }

final class Tracker {
  var views: [String: [String: Any]] = [:]
  var displayed: [String: Bool] = [:]
  var grids: [String: Rex.Grid] = [:]
  var windowSession: [Int: String] = [:]
  var pendingPair: (Int, String)?
  var focusedSession: String?
  var refreshing = Set<String>()
  var dirty = Set<String>()
  var eventsProcesses: [String: Process] = [:] // "" = local server
  var eventsBackoff: [String: Backoff] = [:]
  var rexWasActive = false
  var insets = RexChrome.read()

  func start() {
    Timer.scheduledTimer(withTimeInterval: 1.0 / 60.0, repeats: true) { [weak self] _ in self?.tick() }
    Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
      self?.insets = RexChrome.read()
      self?.learnWindows()
    }
    Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in self?.refreshAll() }
    startEvents(nil)
    for r in config.remotes { startEvents(r.host) }
  }

  func startEvents(_ server: String?) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: config.rexBin)
    p.environment = Rex.environment
    p.arguments = Rex.argv(["events", "--all", "--json"], server: server)
    let out = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    out.fileHandleForReading.readabilityHandler = { [weak self] h in
      let d = h.availableData
      if d.isEmpty { return }
      DispatchQueue.main.async { self?.refreshAll() }
    }
    let started = Date()
    p.terminationHandler = { [weak self] _ in
      DispatchQueue.main.async {
        guard let self else { return }
        let ran = Date().timeIntervalSince(started)
        let wait = server.map { self.eventsBackoff[$0, default: Backoff()].next(after: ran) } ?? 2
        DispatchQueue.main.asyncAfter(deadline: .now() + wait) { self.startEvents(server) }
      }
    }
    do { try p.run(); eventsProcesses[server ?? ""] = p } catch { log("events failed: \(error)") }
  }

  func refreshAll() {
    for s in Set(App.shared.panels.values.map(\.session)) { refresh(s) }
  }

  func refresh(_ session: String) {
    if refreshing.contains(session) { dirty.insert(session); return }
    refreshing.insert(session)
    let mine = App.shared.panels.values.filter { $0.session == session }
    let ids = mine.map(\.id)
    let server = mine.first?.server
    Rex.queue.async {
      let v = Rex.view(session, server: server)
      var shown: [String: Bool] = [:]
      var grids: [String: Rex.Grid] = [:]
      for id in ids {
        guard let sz = Rex.size(block: id, session: session, server: server) else { continue }
        shown[id] = sz.displayed
        if let g = sz.grid { grids[id] = g }
      }
      DispatchQueue.main.async {
        self.refreshing.remove(session)
        for (id, d) in shown { self.displayed[id] = d }
        for (id, g) in grids { self.grids[id] = g }
        if let v { self.views[session] = v; self.reconcile(session) }
        if self.dirty.remove(session) != nil { self.refresh(session) }
      }
    }
  }

  func reconcile(_ session: String) {
    guard let v = views[session] else { return }
    let ids = Set(Tracker.allBlockIDs(v))
    for p in App.shared.panels.values where p.session == session && !ids.contains(p.id) {
      App.shared.closePanel(p.id)
    }
  }

  static func allBlockIDs(_ v: [String: Any]) -> [String] {
    var out: [String] = []
    for w in v["windows"] as? [[String: Any]] ?? [] {
      for l in w["layers"] as? [[String: Any]] ?? [] {
        for b in l["blocks"] as? [[String: Any]] ?? [] { if let id = b["block_id"] as? String { out.append(id) } }
      }
    }
    return out
  }

  static func rexWindows() -> (rex: [RexWindow], order: [Int]) {
    let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[String: Any]] ?? []
    var rex: [RexWindow] = []
    var order: [Int] = []
    for w in list {
      guard let n = w[kCGWindowNumber as String] as? Int else { continue }
      order.append(n)
      let owner = w[kCGWindowOwnerName as String] as? String ?? ""
      let layer = w[kCGWindowLayer as String] as? Int ?? 0
      guard layer == 0, owner == "Rex" || owner.hasPrefix("Rex ") else { continue }
      guard let bd = w[kCGWindowBounds as String] as? NSDictionary,
            let r = CGRect(dictionaryRepresentation: bd), r.width > 200, r.height > 200 else { continue }
      rex.append(RexWindow(number: n, name: w[kCGWindowName as String] as? String ?? "", bounds: r))
    }
    return (rex, order)
  }

  static func placement(of id: String, in view: [String: Any]) -> (rect: CGRect, floating: Bool)? {
    guard let active = view["active_window_id"] as? String,
          let windows = view["windows"] as? [[String: Any]],
          let win = windows.first(where: { w in
            (w["layers"] as? [[String: Any]] ?? []).contains { l in
              (l["blocks"] as? [[String: Any]] ?? []).contains { $0["block_id"] as? String == id }
            }
          }),
          win["window_id"] as? String == active else { return nil }
    if let z = win["zoomed_block_id"] as? String, !z.isEmpty {
      return z == id ? (CGRect(x: 0, y: 0, width: 1, height: 1), false) : nil
    }
    for l in win["layers"] as? [[String: Any]] ?? [] {
      if let r = find(id, in: l["layout"]) {
        if l["kind"] as? String == "tiled" { return (r, false) }
        if (l["state"] as? String) == "minimized" { return nil }
        return (r, true)
      }
    }
    return nil
  }

  static func rect(_ any: Any?) -> CGRect? {
    guard let a = any as? [NSNumber], a.count == 4 else { return nil }
    return CGRect(x: a[0].doubleValue, y: a[1].doubleValue, width: a[2].doubleValue, height: a[3].doubleValue)
  }

  static func find(_ id: String, in node: Any?) -> CGRect? {
    if let d = node as? [String: Any] {
      if d["block_id"] as? String == id { return rect(d["rect"]) }
      for (_, v) in d { if let r = find(id, in: v) { return r } }
    } else if let a = node as? [Any] {
      for v in a { if let r = find(id, in: v) { return r } }
    }
    return nil
  }

  static func focused(in view: [String: Any]) -> String? {
    guard let active = view["active_window_id"] as? String,
          let w = (view["windows"] as? [[String: Any]])?.first(where: { $0["window_id"] as? String == active }) else { return nil }
    return w["focused_block_id"] as? String
  }

  func tick() {
    let panels = App.shared.panels.values
    if panels.isEmpty { return }
    let (rexWins, order) = Tracker.rexWindows()
    let rexActive = NSWorkspace.shared.frontmostApplication?.bundleIdentifier?.hasPrefix("com.superlogical.rex") == true
    let primaryHeight = NSScreen.screens.first?.frame.height ?? 0

    for p in panels {
      guard displayed[p.id] == true, let v = views[p.session], let place = Tracker.placement(of: p.id, in: v) else { hide(p); continue }
      let ins = insets
      let frac = place.rect
      guard let rw = window(for: p, place, v, rexWins, primaryHeight) else { hide(p); continue }

      let key = "\(frac) \(place.floating) \(ins) \(rw.number)"
      if key != p.layoutKey {
        p.layoutKey = key
        p.settleUntil = Date().addingTimeInterval(0.4)
        if p.window.isKeyWindow { p.pendingFocus = true }
      }
      if Date() < p.settleUntil { hide(p); continue }
      let (body, radius) = Tracker.body(frac, floating: place.floating, in: rw.bounds, ins)
      if let l = p.window.contentView?.layer, l.cornerRadius != CGFloat(radius) { l.cornerRadius = CGFloat(radius) }
      guard body.width > 20, body.height > 20 else { hide(p); continue }
      let x0 = (body.minX).rounded(.up), x1 = (body.maxX).rounded(.down)
      let y0 = (body.minY).rounded(.up), y1 = (body.maxY).rounded(.down)
      let ns = NSRect(x: x0, y: primaryHeight - y1, width: x1 - x0, height: y1 - y0)
      if ns != p.lastFrame { p.window.setFrame(ns, display: true); p.lastFrame = ns }

      let mine = p.window.windowNumber
      let iMine = order.firstIndex(of: mine), iRex = order.firstIndex(of: rw.number)
      let ours = Set(App.shared.panels.values.map { $0.window.windowNumber })
      var stacked = false
      if let iMine, let iRex, iMine < iRex {
        stacked = order[(iMine + 1)..<iRex].allSatisfy { ours.contains($0) }
      }
      if !p.visible || !stacked { p.window.order(.above, relativeTo: rw.number) }
      p.visible = true
      if p.pendingFocus {
        p.pendingFocus = false
        App.shared.focus(p)
      }

      let isFocused = Tracker.focused(in: v) == p.id
      if isFocused && !p.focusedInRex && rexActive {
        App.shared.focus(p)
      }
      p.focusedInRex = isFocused
    }
    rexWasActive = rexActive
  }

  func learnWindows() {
    let wins = Tracker.rexWindows().rex
    let live = Set(wins.map(\.number))
    windowSession = windowSession.filter { live.contains($0.key) }
    focusedSession = (RexChrome.value("lastFocusedSession") as? Data)
      .flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] }?["sessionID"] as? String
    let rexActive = NSWorkspace.shared.frontmostApplication?.bundleIdentifier?.hasPrefix("com.superlogical.rex") == true
    guard rexActive, let front = wins.first, let session = focusedSession else { pendingPair = nil; return }
    if let p = pendingPair, p.0 == front.number, p.1 == session {
      windowSession = windowSession.filter { $0.value != session }
      windowSession[front.number] = session
    }
    pendingPair = (front.number, session)
  }

  func window(for p: Panel, _ place: (rect: CGRect, floating: Bool), _ v: [String: Any], _ rexWins: [RexWindow], _ primaryHeight: CGFloat) -> RexWindow? {
    let label = v["label"] as? String ?? ""
    if let w = rexWins.first(where: { !$0.name.isEmpty && ($0.name == label || $0.name.hasSuffix(" - \(label)")) }) { return w }
    if let w = rexWins.first(where: { windowSession[$0.number] == p.session }) { return w }
    // The Rex app only records local sessions as focused. A remote pane that an
    // app on this Mac is showing (displayed checks that) is in one of its windows.
    guard p.session == focusedSession || (p.server != nil && displayed[p.id] == true) else { return nil }
    let free = rexWins.filter { windowSession[$0.number] == nil }
    if free.count == 1 { return free[0] }
    guard free.count > 1, let g = grids[p.id] else { return nil }
    let ranked = free.map { ($0, score($0)) }.sorted { $0.1 < $1.1 }
    return ranked[1].1 - ranked[0].1 > 2 ? ranked[0].0 : nil
    func score(_ w: RexWindow) -> Double {
      let body = Tracker.body(place.rect, floating: place.floating, in: w.bounds, insets).body
      let s = Tracker.scale(at: w.bounds, primaryHeight: primaryHeight)
      return abs(body.width - g.columns * g.cellWidth / s) + abs(body.height - g.rows * g.cellHeight / s)
    }
  }

  static func body(_ frac: CGRect, floating: Bool, in b: CGRect, _ ins: Insets) -> (body: CGRect, radius: Double) {
    let area = floating
      ? CGRect(x: b.minX + ins.floatLeft, y: b.minY + ins.floatTop,
               width: b.width - ins.floatLeft - ins.floatRight, height: b.height - ins.floatTop)
      : CGRect(x: b.minX + ins.left, y: b.minY + ins.top,
               width: b.width - ins.left - ins.right, height: b.height - ins.top - ins.bottom)
    var card = CGRect(x: area.minX + frac.minX * area.width, y: area.minY + frac.minY * area.height,
                      width: frac.width * area.width, height: frac.height * area.height)
    var header = ins.header, radius = ins.radius
    if floating {
      card = card.insetBy(dx: 2, dy: 2)
      header = ins.floatHeader; radius = 10
    } else {
      let g = ins.gap / 2, eps = 0.001
      if frac.minX > eps { card.origin.x += g; card.size.width -= g }
      if frac.maxX < 1 - eps { card.size.width -= g }
      if frac.minY > eps { card.origin.y += g; card.size.height -= g }
      if frac.maxY < 1 - eps { card.size.height -= g }
    }
    return (CGRect(x: card.minX, y: card.minY + header, width: card.width, height: card.height - header), radius)
  }

  static func scale(at r: CGRect, primaryHeight: CGFloat) -> Double {
    let center = NSPoint(x: r.midX, y: primaryHeight - r.midY)
    return Double(NSScreen.screens.first { $0.frame.contains(center) }?.backingScaleFactor ?? 2)
  }

  func hide(_ p: Panel) {
    if p.visible { p.window.orderOut(nil); p.visible = false }
  }
}

final class Server {
  var listener: NWListener!

  static func refuse(method: String, path: String, headers: [String: String]) -> (Int, String)? {
    if headers["origin"] != nil || headers["sec-fetch-site"] != nil || headers["sec-fetch-mode"] != nil {
      return (403, "rexweb doesn't accept requests from web pages")
    }
    // A name other than loopback means a web page rebound its DNS to us. The port can
    // differ: on a remote, this RexWeb is on that machine's port for this Mac.
    let host = (headers["host"] ?? "").split(separator: ":", omittingEmptySubsequences: false)
    guard host.count == 2, ["127.0.0.1", "localhost"].contains(host[0]), Int(host[1]) != nil else {
      return (403, "rexweb only accepts requests to 127.0.0.1:\(config.port)")
    }
    guard method == "POST" else { return (405, "use POST") }
    let route = path.split(separator: "?").first.map(String.init) ?? path
    if route == "/health" { return nil }
    guard Auth.matches(headers["x-rexweb-token"]) else {
      return (401, "missing or wrong token; send the contents of ~/.rexweb/token in an x-rexweb-token header")
    }
    return nil
  }

  func start() {
    do {
      let params = NWParameters.tcp
      params.requiredLocalEndpoint = NWEndpoint.hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(config.port))!)
      params.allowLocalEndpointReuse = true
      listener = try NWListener(using: params)
    } catch { log("listen failed: \(error)"); exit(1) }
    listener.newConnectionHandler = { conn in
      conn.start(queue: .main)
      self.read(conn, Data())
    }
    listener.stateUpdateHandler = { st in
      if case .failed(let e) = st { log("listener failed: \(e)"); exit(1) }
    }
    listener.start(queue: .main)
  }

  func read(_ conn: NWConnection, _ sofar: Data) {
    conn.receive(minimumIncompleteLength: 1, maximumLength: 1 << 22) { data, _, done, _ in
      var buf = sofar
      if let data { buf.append(data) }
      guard let split = buf.range(of: Data("\r\n\r\n".utf8)) else {
        return done ? conn.cancel() : self.read(conn, buf)
      }
      let head = String(decoding: buf[..<split.lowerBound], as: UTF8.self)
      let lines = head.split(separator: "\r\n")
      var headers: [String: String] = [:]
      for line in lines.dropFirst() {
        guard let c = line.firstIndex(of: ":") else { continue }
        headers[line[..<c].lowercased()] = line[line.index(after: c)...].trimmingCharacters(in: .whitespaces)
      }
      let length = Int(headers["content-length"] ?? "") ?? 0
      let body = buf[split.upperBound...]
      if body.count < length && !done { return self.read(conn, buf) }
      let request = lines.first?.split(separator: " ") ?? []
      let method = request.first.map(String.init) ?? ""
      let path = request.dropFirst().first.map(String.init) ?? "/"
      let respond = { (status: Int, out: Any) in
        let bytes = (try? JSONSerialization.data(withJSONObject: out, options: [.fragmentsAllowed])) ?? Data("{}".utf8)
        let top = "HTTP/1.1 \(status) X\r\ncontent-type: application/json\r\ncontent-length: \(bytes.count)\r\nconnection: close\r\n\r\n"
        conn.send(content: Data(top.utf8) + bytes, completion: .contentProcessed { _ in conn.cancel() })
      }
      if let refusal = Server.refuse(method: method, path: path, headers: headers) { return respond(refusal.0, ["error": refusal.1]) }
      let input = (try? JSONSerialization.jsonObject(with: Data(body))) as? [String: Any] ?? [:]
      App.shared.handle(path: path, input: input, reply: respond)
    }
  }
}

enum JS {
  // Installed at document start in every frame (page world). Wraps console,
  // fetch and XHR, and catches uncaught errors, failed resource loads and CSP
  // blocks, posting each to the "rexwebLog" handler. What a page posts is the
  // page's own text: treat it as data. Always calls through to the original.
  static let capture = #"""
  (() => {
    if (window.__rexwebCapture) return;
    Object.defineProperty(window, '__rexwebCapture', { value: true });
    const handler = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.rexwebLog;
    if (!handler) return;
    const frame = window === window.top ? undefined : location.href;
    const post = (m) => { try { if (frame) m.frame = frame; handler.postMessage(m); } catch (_) {} };
    const clip = (s, n = 2000) => (s = String(s), s.length > n ? s.slice(0, n) + '…' : s);
    const abs = (u) => {
      let s; try { s = new URL(String(u), location.href).href; } catch (_) { s = String(u); }
      return /^data:/.test(s) && s.length > 80 ? s.slice(0, 60) + '…(' + s.length + ' chars)' : s;
    };
    const errText = (e) => (e && e.name ? e.name + ': ' : '') + (e && e.message !== undefined ? e.message : String(e));
    const show = (v, d = 0, seen = new WeakSet()) => {
      if (typeof v === 'string') return d ? JSON.stringify(v) : v;
      if (typeof v === 'function') return '[Function ' + (v.name || 'anonymous') + ']';
      if (v === null || typeof v !== 'object') return String(v);
      if (seen.has(v)) return '[Circular]';
      seen.add(v);
      try {
        if (v instanceof Error) return errText(v);
        if (typeof Element !== 'undefined' && v instanceof Element) {
          return d ? '<' + v.tagName.toLowerCase() + (v.id ? '#' + v.id : '') + '>' : clip(v.outerHTML, 300);
        }
        if (d > 3) return Array.isArray(v) ? '[Array]' : '{…}';
        if (Array.isArray(v)) {
          const items = v.slice(0, 50).map((x) => show(x, d + 1, seen));
          if (v.length > 50) items.push('…' + (v.length - 50) + ' more');
          return '[' + items.join(', ') + ']';
        }
        if (v instanceof Map) return 'Map(' + v.size + ')';
        if (v instanceof Set) return 'Set(' + v.size + ')';
        const keys = Object.keys(v);
        const parts = keys.slice(0, 50).map((k) => { let x; try { x = v[k]; } catch (_) { x = '[getter threw]'; } return k + ': ' + show(x, d + 1, seen); });
        if (keys.length > 50) parts.push('…' + (keys.length - 50) + ' more');
        return '{' + parts.join(', ') + '}';
      } catch (_) {
        return Object.prototype.toString.call(v);
      }
    };
    // console.log('%s is %d', a, b): apply the format, drop %c styles
    const format = (args) => {
      if (typeof args[0] !== 'string' || !args[0].includes('%')) return args.map((a) => show(a)).join(' ');
      let i = 1;
      const head = args[0].replace(/%[sdifoOc%]/g, (m) => {
        if (m === '%%') return '%';
        if (i >= args.length) return m;
        const a = args[i++];
        if (m === '%c') return '';
        if (m === '%d' || m === '%i') return String(parseInt(a));
        if (m === '%f') return String(parseFloat(a));
        return show(a);
      });
      return [head].concat(args.slice(i).map((a) => show(a))).join(' ');
    };
    const here = () => String(new Error().stack || '').split('\n').slice(2).join('\n');
    const say = (level, args, stack) => {
      if (window.__rexwebQuiet) return;
      const m = { kind: 'console', level, text: clip(format(args)) };
      const err = args.find((a) => a instanceof Error);
      if (stack || err) m.stack = clip(stack || err.stack || '', 4000);
      post(m);
    };
    for (const level of ['log', 'info', 'warn', 'error', 'debug', 'trace']) {
      const orig = console[level];
      if (typeof orig !== 'function') continue;
      console[level] = function (...args) {
        try { say(level === 'trace' ? 'log' : level, args, level === 'trace' || level === 'error' ? here() : undefined); } catch (_) {}
        return orig.apply(this, args);
      };
    }
    const origAssert = console.assert;
    if (typeof origAssert === 'function') {
      console.assert = function (cond, ...args) {
        if (!cond) { try { say('error', ['Assertion failed:'].concat(args), here()); } catch (_) {} }
        return origAssert.apply(this, arguments);
      };
    }

    addEventListener('error', (e) => {
      const t = e.target;
      if (t && t !== window && t.tagName) {
        const url = t.currentSrc || t.src || t.href;
        if (url) post({ kind: 'network', type: t.tagName.toLowerCase(), method: 'GET', url: abs(url), error: 'failed to load' });
        return;
      }
      const m = { kind: 'console', level: 'error', text: clip('Uncaught ' + (e.error ? errText(e.error) : e.message)) };
      if (e.filename) m.source = e.filename + ':' + e.lineno + ':' + e.colno;
      if (e.error && e.error.stack) m.stack = clip(e.error.stack, 4000);
      post(m);
    }, true);
    addEventListener('unhandledrejection', (e) => {
      const r = e.reason;
      const m = { kind: 'console', level: 'error', text: clip('Unhandled promise rejection: ' + (r instanceof Error ? errText(r) : show(r))) };
      if (r && r.stack) m.stack = clip(r.stack, 4000);
      post(m);
    });
    addEventListener('securitypolicyviolation', (e) => {
      post({ kind: 'console', level: 'error', text: clip('Content Security Policy blocked ' + (e.blockedURI || 'a resource') + ' (' + e.violatedDirective + ')'),
             source: e.sourceFile ? e.sourceFile + ':' + e.lineNumber : undefined });
    });

    const origFetch = window.fetch;
    if (typeof origFetch === 'function') {
      window.fetch = function (input, init) {
        const t0 = performance.now();
        const isReq = typeof Request !== 'undefined' && input instanceof Request;
        const m = { kind: 'network', type: 'fetch', method: String((init && init.method) || (isReq && input.method) || 'GET').toUpperCase(),
                    url: abs(isReq ? input.url : input) };
        const p = origFetch.apply(this, arguments);
        p.then((r) => {
          m.status = r.status;
          m.ms = Math.round(performance.now() - t0);
          if (r.type === 'opaque') { m.opaque = true; return post(m); }
          if (r.ok) return post(m);
          r.clone().text().then((b) => { m.body = clip(b, 1000); post(m); }, () => post(m));
        }, (err) => {
          m.ms = Math.round(performance.now() - t0);
          m.error = clip(err && err.name === 'AbortError' ? 'aborted' : errText(err));
          post(m);
        });
        return p;
      };
    }

    const xhrs = new WeakMap();
    const X = XMLHttpRequest.prototype, origOpen = X.open, origSend = X.send;
    X.open = function (method, url) {
      xhrs.set(this, { kind: 'network', type: 'xhr', method: String(method).toUpperCase(), url: abs(url) });
      return origOpen.apply(this, arguments);
    };
    X.send = function () {
      const m = xhrs.get(this), x = this;
      if (m) {
        const t0 = performance.now();
        x.addEventListener('loadend', () => {
          m.status = x.status;
          m.ms = Math.round(performance.now() - t0);
          if (x.status === 0) m.error = 'network error, blocked, or aborted';
          else if (x.status >= 400 && (x.responseType === '' || x.responseType === 'text')) m.body = clip(x.responseText, 1000);
          post(m);
        });
      }
      return origSend.apply(this, arguments);
    };
  })();
  """#

  // React Grab (vendor/react-grab), on loopback and file pages only, main
  // frame. Its own auto-start is held off so RexWeb can start it with
  // telemetry off; an app that ships its own copy keeps it, and gets the
  // rexweb plugin added. Picks go to the "rexwebPick" handler.
  static let grabBefore = #"""
  (function () {
    var h = location.hostname;
    if (!(location.protocol === 'file:' || h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || /\.localhost$/.test(h))) return;
    var prev = window.__REACT_GRAB_DISABLED__;
    window.__REACT_GRAB_DISABLED__ = true;
    try {
  """#

  static let grabAfter = #"""
    } finally {
      if (prev === undefined) delete window.__REACT_GRAB_DISABLED__; else window.__REACT_GRAB_DISABLED__ = prev;
    }
    var M = globalThis.__REACT_GRAB_MODULE__;
    var pick = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.rexwebPick;
    if (!M || !pick) return;
    var cssPath = function (el) {
      var parts = [];
      while (el && el.nodeType === 1 && parts.length < 6) {
        if (el.id && document.querySelectorAll('#' + CSS.escape(el.id)).length === 1) { parts.unshift('#' + CSS.escape(el.id)); break; }
        var tag = el.tagName.toLowerCase(), parent = el.parentElement;
        if (!parent) { parts.unshift(tag); break; }
        var same = Array.prototype.filter.call(parent.children, function (c) { return c.tagName === el.tagName; });
        parts.unshift(same.length > 1 ? tag + ':nth-of-type(' + (same.indexOf(el) + 1) + ')' : tag);
        el = parent;
      }
      return parts.join(' > ');
    };
    var rectOf = function (el) { var r = el.getBoundingClientRect(); return { x: r.left, y: r.top, w: r.width, h: r.height }; };
    var describe = async function (elements) {
      var src = null;
      try { src = elements[0] && window.__REACT_GRAB__ && await window.__REACT_GRAB__.getSource(elements[0]); } catch (_) {}
      return {
        source: src && src.filePath ? src.filePath + (src.lineNumber ? ':' + src.lineNumber + (src.columnNumber ? ':' + src.columnNumber : '') : '') : undefined,
        component: (src && src.componentName) || undefined,
        selectors: elements.map(cssPath),
      };
    };
    var send = async function (elements, content) {
      try {
        elements = Array.prototype.slice.call(elements || [], 0, 20);
        var d = await describe(elements);
        pick.postMessage({
          kind: 'pick', content: String(content || ''), url: location.href, title: document.title,
          source: d.source, component: d.component, selectors: d.selectors, rects: elements.map(rectOf),
        });
      } catch (_) {}
    };

    // Notes: React Grab's Comment (select an element, press Enter, type what
    // to change) adds a numbered marker and a row in a panel instead of a
    // pick. Send hands the batch to RexWeb, which keeps each note as a pick
    // and passes the batch to the agent's pane when it can confirm one.
    var notes = [], host = null, root = null, status = '', sending = false, raf = 0;
    var color = '#ff5a1f';
    var el = function (tag, css, text) { var e = document.createElement(tag); if (css) e.style.cssText = css; if (text != null) e.textContent = text; return e; };
    var alive = function (n) {
      var live = n.elements.filter(function (e) { return e.isConnected; });
      if (!live.length) {
        // React may have replaced the node: find it again by its selector
        live = n.selectors.map(function (s) { try { return document.querySelector(s); } catch (_) { return null; } }).filter(Boolean);
        if (live.length) n.elements = live;
      }
      return live;
    };
    var unionRect = function (els) {
      var b = null;
      els.forEach(function (e) {
        var r = e.getBoundingClientRect();
        b = b ? { l: Math.min(b.l, r.left), t: Math.min(b.t, r.top), r: Math.max(b.r, r.right), b: Math.max(b.b, r.bottom) }
              : { l: r.left, t: r.top, r: r.right, b: r.bottom };
      });
      return b;
    };
    var ensureHost = function () {
      if (host && host.isConnected) return;
      host = el('div', 'position:fixed;inset:0;pointer-events:none;z-index:2147483646;');
      host.id = '__rexweb_notes';
      host.setAttribute('data-react-grab-ignore', '');
      root = host.attachShadow({ mode: 'open' });
      (document.body || document.documentElement).appendChild(host);
    };
    // React Grab's comment mode: the next element clicked opens its text box
    var addNote = function () { var g = window.__rexwebGrab; if (g) g.comment(); };
    var place = function () {
      raf = 0;
      if (!root) return;
      root.querySelectorAll('[data-marker]').forEach(function (m) {
        var n = notes[+m.dataset.marker], live = n && alive(n), b = live && live.length && unionRect(live);
        if (!b || b.r - b.l < 1) { m.style.display = 'none'; return; }
        m.style.display = '';
        var box = m.firstChild, dot = m.lastChild;
        box.style.left = (b.l - 3) + 'px'; box.style.top = (b.t - 3) + 'px';
        box.style.width = (b.r - b.l + 6) + 'px'; box.style.height = (b.b - b.t + 6) + 'px';
        dot.style.left = Math.max(2, b.l - 11) + 'px'; dot.style.top = Math.max(2, b.t - 11) + 'px';
      });
      if (notes.length) raf = requestAnimationFrame(place); // layout moves under us; a few rects per frame is cheap
    };
    var render = function () {
      if (!notes.length && !status) { if (host) host.remove(); host = root = null; return; }
      ensureHost();
      root.textContent = '';
      notes.forEach(function (n, i) {
        var m = el('div', 'position:fixed;inset:0;pointer-events:none;');
        m.dataset.marker = i;
        m.appendChild(el('div', 'position:fixed;box-sizing:border-box;border:2px solid ' + color + ';border-radius:5px;background:' + color + '14;'));
        m.appendChild(el('div', 'position:fixed;min-width:22px;height:22px;padding:0 5px;box-sizing:border-box;border-radius:11px;background:' + color +
          ';color:#fff;font:700 12px/22px -apple-system,system-ui,sans-serif;text-align:center;box-shadow:0 1px 4px #0004;', String(i + 1)));
        root.appendChild(m);
      });
      var panel = el('div', 'position:fixed;left:12px;bottom:12px;width:300px;max-height:50vh;display:flex;flex-direction:column;pointer-events:auto;' +
        'background:#1c1c1e;color:#f2f2f7;border-radius:10px;box-shadow:0 6px 24px #0006;font:13px/1.35 -apple-system,system-ui,sans-serif;overflow:hidden;');
      panel.appendChild(el('div', 'padding:8px 10px;font-weight:600;border-bottom:1px solid #ffffff1a;',
        notes.length ? 'Notes for the agent (' + notes.length + ')' : 'Notes for the agent'));
      var list = el('div', 'overflow:auto;');
      notes.forEach(function (n, i) {
        var row = el('div', 'display:flex;gap:8px;align-items:flex-start;padding:6px 10px;cursor:pointer;border-bottom:1px solid #ffffff0d;');
        row.title = 'Scroll to it';
        row.appendChild(el('span', 'flex:none;color:' + color + ';font-weight:700;min-width:16px;', String(i + 1)));
        var text = el('div', 'flex:1;min-width:0;');
        text.appendChild(el('div', 'white-space:pre-wrap;word-break:break-word;', n.comment));
        var where = [n.component && '<' + n.component + '>', n.source && n.source.split('/').slice(-1)[0]].filter(Boolean).join(' · ');
        if (where) text.appendChild(el('div', 'color:#8e8e93;font-size:11px;margin-top:2px;', where));
        row.appendChild(text);
        var x = el('button', 'flex:none;all:unset;cursor:pointer;color:#8e8e93;padding:0 4px;font-size:15px;line-height:1;', '×');
        x.title = 'Delete note';
        x.onclick = function (ev) { ev.stopPropagation(); notes.splice(i, 1); render(); };
        row.appendChild(x);
        row.onclick = function () { var live = alive(n); if (live[0]) live[0].scrollIntoView({ block: 'center', behavior: 'smooth' }); };
        list.appendChild(row);
      });
      panel.appendChild(list);
      if (status) panel.appendChild(el('div', 'padding:6px 10px;color:#c7c7cc;font-size:12px;white-space:pre-wrap;', status));
      var bar = el('div', 'display:flex;gap:6px;padding:8px 10px;justify-content:flex-end;');
      var button = function (label, primary, fn) {
        var b = el('button', 'all:unset;cursor:pointer;padding:4px 10px;border-radius:6px;font-weight:600;' +
          (primary ? 'background:' + color + ';color:#fff;' : 'background:#ffffff1a;color:#f2f2f7;'), label);
        b.onclick = fn;
        bar.appendChild(b);
        return b;
      };
      if (!notes.length) button('Close', false, function () { status = ''; render(); });
      else button('Clear', false, function () { notes = []; status = ''; render(); });
      button('Add note', false, addNote);
      if (notes.length) {
        var s = button(sending ? 'Sending…' : 'Send', true, function () { if (!sending) sendNotes(); });
        if (sending) s.style.opacity = '.6';
      }
      panel.appendChild(bar);
      root.appendChild(panel);
      if (!raf) raf = requestAnimationFrame(place);
    };
    var sendNotes = function () {
      sending = true; status = ''; render();
      pick.postMessage({
        kind: 'notes', url: location.href, title: document.title,
        items: notes.map(function (n) {
          var live = alive(n);
          return { comment: n.comment, content: n.content, source: n.source, component: n.component,
                   selectors: n.selectors, rects: live.map(rectOf) };
        }),
      });
      // RexWeb answers through __rexwebNotes.sent; don't strand the button if it never does
      setTimeout(function () { if (sending) window.__rexwebNotes.sent({ error: 'RexWeb did not answer. Your notes are still here.' }); }, 15000);
    };
    var lastRaw = null;
    var copied = async function (elements, content) {
      // A comment arrives as "comment\n" + what a plain copy would have been
      var raw = lastRaw; lastRaw = null;
      content = String(content || '');
      if (raw == null || content === raw || content.slice(-(raw.length + 1)) !== '\n' + raw) return send(elements, content);
      try {
        elements = Array.prototype.slice.call(elements || [], 0, 20);
        var d = await describe(elements);
        notes.push({ elements: elements, comment: content.slice(0, content.length - raw.length - 1).trim(), content: raw,
                     source: d.source, component: d.component, selectors: d.selectors });
        status = '';
        render();
      } catch (_) {}
    };
    Object.defineProperty(window, '__rexwebNotes', { configurable: true, value: {
      count: function () { return notes.length; },
      open: function () { if (!notes.length) status = 'Pick an element and type what to change. Add as many notes as you like, then Send.'; render(); addNote(); },
      // RexWeb's answer to a Send: {seqs, to} when it went to an agent's pane, {seqs, pulled} when
      // `rexweb annotate` was waiting for it, {seqs, reason} when it was only kept as picks, {error}
      sent: function (r) {
        sending = false;
        if (r && r.error) { status = 'Not sent: ' + r.error; return render(); }
        var kept = r && r.seqs && r.seqs.length ? 'Kept as picks #' + r.seqs[0] + (r.seqs.length > 1 ? '–#' + r.seqs[r.seqs.length - 1] : '') + '. ' : '';
        status = r && r.to ? 'Sent to the agent in pane ' + r.to + '. ' + kept
               : r && r.pulled ? 'Handed to the agent waiting in "rexweb annotate". ' + kept
               : kept + 'Not sent to an agent' + (r && r.reason ? ': ' + r.reason : '') + '. Ask it to run "rexweb picks".';
        notes = [];
        render();
        setTimeout(function () { if (!notes.length && !sending) { status = ''; render(); } }, 8000);
      },
    } });
    var start = function () {
      var api = window.__REACT_GRAB__;
      if (!api) {
        window.__rexwebQuiet = true; // its startup banner isn't the app's console output
        try { api = M.init({ telemetry: false }); M.setGlobalApi(api); } finally { window.__rexwebQuiet = false; }
      }
      if (!api) return;
      api.registerPlugin({ name: 'rexweb', hooks: {
        // runs after React Grab's own transforms: remember the plain copy so a comment can be split off it
        transformCopyContent: function (content) { lastRaw = String(content); return content; },
        onCopySuccess: copied,
        // keep "open in editor" local: without this React Grab falls back to react-grab.com/open-file
        onOpenFile: function (filePath, lineNumber) { pick.postMessage({ kind: 'open', filePath: String(filePath), line: lineNumber || 0 }); return true; },
      } });
      Object.defineProperty(window, '__rexwebGrab', { value: api, configurable: true });
    };
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true }); else start();
  }).call(window);
  """#

  static let grab: String? = {
    guard let url = Bundle.main.url(forResource: "react-grab.global", withExtension: "js"),
          let bundle = try? String(contentsOf: url, encoding: .utf8) else { return nil }
    return grabBefore + bundle + "\n" + grabAfter
  }()

  // Shows what an agent is doing: an outline around the element, a ripple at
  // the click point, and a label. Lives in a shadow root that ignores the
  // mouse and fades out after a second. `screenshot` removes it first.
  static let show = #"""
  let rect = args.rect, label = args.label || '';
  if (!rect && args.target) {
    const t = args.target;
    const el = /^@?e\d+$/.test(t) ? document.querySelector(`[data-rexweb-ref="${t.replace('@','')}"]`) : document.querySelector(t);
    if (el) { const r = el.getBoundingClientRect(); rect = { x: r.left, y: r.top, w: r.width, h: r.height }; }
  }
  let host = document.getElementById('__rexweb_actions');
  if (!host) {
    host = document.createElement('div');
    host.id = '__rexweb_actions';
    host.setAttribute('data-react-grab-ignore', '');
    host.setAttribute('aria-hidden', 'true');
    host.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:2147483647;';
    host.attachShadow({ mode: 'open' });
    (document.body || document.documentElement).appendChild(host);
  }
  const root = host.shadowRoot, made = [];
  const add = (css) => { const d = document.createElement('div'); d.style.cssText = 'position:fixed;box-sizing:border-box;transition:opacity .3s;' + css; root.appendChild(d); made.push(d); return d; };
  const color = '#ff5a1f';
  if (rect) add(`left:${rect.x - 3}px;top:${rect.y - 3}px;width:${rect.w + 6}px;height:${rect.h + 6}px;border:2px solid ${color};border-radius:6px;box-shadow:0 0 0 4px ${color}33;`);
  if (args.x != null) {
    const dot = add(`left:${args.x - 12}px;top:${args.y - 12}px;width:24px;height:24px;border-radius:50%;background:${color}55;border:2px solid ${color};`);
    dot.animate([{ transform: 'scale(.4)', opacity: 1 }, { transform: 'scale(1.6)', opacity: 0 }], { duration: 700, easing: 'ease-out', fill: 'forwards' });
  }
  if (label) {
    const pill = add(`font:600 12px/1.2 -apple-system,system-ui,sans-serif;color:#fff;background:${color};padding:4px 8px;border-radius:6px;white-space:nowrap;max-width:60vw;overflow:hidden;text-overflow:ellipsis;`);
    pill.textContent = label;
    if (rect) {
      const above = rect.y > 30;
      pill.style.left = Math.max(4, Math.min(rect.x, innerWidth - 200)) + 'px';
      pill.style.top = (above ? rect.y - 28 : Math.min(innerHeight - 28, rect.y + rect.h + 8)) + 'px';
    } else {
      pill.style.left = '50%'; pill.style.bottom = '16px'; pill.style.transform = 'translateX(-50%)';
    }
  }
  setTimeout(() => { made.forEach((d) => (d.style.opacity = '0')); setTimeout(() => made.forEach((d) => d.remove()), 350); }, args.ms || 1100);
  return true;
  """#

  static let hideShow = #"""
  document.getElementById('__rexweb_actions')?.remove();
  return true;
  """#

  // React Grab's toolbar and the notes panel: hidden in screenshots and recordings, then put back
  static let grabToolbar = #"""
  for (const el of document.querySelectorAll('body > [data-react-grab], html > [data-react-grab], #__rexweb_notes')) {
    if (args.hide) { el.dataset.rexwebHidden = '1'; el.style.setProperty('visibility', 'hidden', 'important'); }
    else if (el.dataset.rexwebHidden) { delete el.dataset.rexwebHidden; el.style.removeProperty('visibility'); }
  }
  return true;
  """#

  static let snapshot = #"""
  const max = args.max || 400;
  const sel = 'a[href],button,input,textarea,select,summary,[role=button],[role=link],[role=checkbox],[role=tab],[role=menuitem],[role=option],[role=switch],[contenteditable=""],[contenteditable=true],[onclick],[tabindex]:not([tabindex="-1"])';
  const vis = el => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const name = el => (el.getAttribute('aria-label') || el.labels?.[0]?.innerText || el.innerText || el.value ||
    el.getAttribute('placeholder') || el.getAttribute('title') || el.getAttribute('alt') || el.getAttribute('name') || '')
    .replace(/\s+/g, ' ').trim().slice(0, 80);
  document.querySelectorAll('[data-rexweb-ref]').forEach(e => e.removeAttribute('data-rexweb-ref'));
  const lines = []; let n = 0;
  for (const el of document.querySelectorAll(sel)) {
    if (n >= max || !vis(el)) continue;
    const ref = 'e' + (++n); el.setAttribute('data-rexweb-ref', ref);
    const tag = el.tagName.toLowerCase();
    const role = el.getAttribute('role') || (tag === 'a' ? 'link' : tag === 'input' ? (el.type || 'text') : tag);
    let extra = '';
    if (tag === 'a') extra = ' -> ' + el.getAttribute('href');
    if ('checked' in el && (el.type === 'checkbox' || el.type === 'radio')) extra += el.checked ? ' [checked]' : ' [ ]';
    if ((tag === 'textarea' || (tag === 'input' && !['checkbox','radio','password','hidden','submit','button'].includes(el.type))) && el.value) extra += ' value=' + JSON.stringify(el.value.slice(0, 60));
    if (el.disabled) extra += ' [disabled]';
    lines.push(`[${ref}] ${role} "${name(el)}"${extra}`);
  }
  const text = (document.body?.innerText || '').replace(/\n{3,}/g, '\n\n').slice(0, args.textMax || 6000);
  return { url: location.href, title: document.title, elements: lines.join('\n'), text };
  """#

  static let resolve = #"""
  const t = args.target;
  const el = /^@?e\d+$/.test(t) ? document.querySelector(`[data-rexweb-ref="${t.replace('@','')}"]`) : document.querySelector(t);
  if (!el) return { error: 'no element for ' + t + ' (run snapshot first for e-refs)' };
  el.scrollIntoView({ block: 'center', inline: 'center', behavior: 'instant' });
  const r = el.getBoundingClientRect();
  const name = (el.getAttribute('aria-label') || el.innerText || el.value || el.getAttribute('placeholder') || '').trim().split('\n')[0].slice(0, 40);
  return { x: r.left + r.width / 2, y: r.top + r.height / 2, tag: el.tagName.toLowerCase(), name,
           rect: { x: r.left, y: r.top, w: r.width, h: r.height } };
  """#

  static let fill = #"""
  const t = args.target;
  let el = t ? (/^@?e\d+$/.test(t) ? document.querySelector(`[data-rexweb-ref="${t.replace('@','')}"]`) : document.querySelector(t)) : document.activeElement;
  if (!el) return { error: 'no element for ' + t };
  el.focus();
  if (el.isContentEditable) {
    const range = document.createRange();
    range.selectNodeContents(el);
    const sel = window.getSelection();
    sel.removeAllRanges(); sel.addRange(range);
    if (args.clear) { document.execCommand('delete'); } else { sel.collapseToEnd(); }
    return { native: true };
  } else {
    const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    const set = Object.getOwnPropertyDescriptor(proto, 'value').set;
    set.call(el, (args.clear ? '' : el.value) + args.text);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  }
  if (args.submit) {
    const f = el.form; if (f) { f.requestSubmit ? f.requestSubmit() : f.submit(); }
    else el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, bubbles: true }));
  }
  return { ok: true };
  """#

  static func evaluate(_ code: String, asExpression: Bool) -> String {
    let body = asExpression ? "return (\n\(code)\n);" : code
    return """
    const __v = await (async () => { \(body) })();
    try { return JSON.parse(JSON.stringify(__v === undefined ? null : __v)); } catch (e) { return String(__v); }
    """
  }

  static let exists = #"""
  if (args.selector) return !!document.querySelector(args.selector);
  if (args.text) return (document.body?.innerText || '').includes(args.text);
  return document.readyState === 'complete';
  """#
}

enum Links {
  static let fallbackFile = Config.dir.appendingPathComponent("fallback-browser")
  static let selfID = Bundle.main.bundleIdentifier ?? "dev.coey.rexweb"

  static var fallbackID: String {
    if !config.fallbackBrowser.isEmpty { return config.fallbackBrowser }
    if let saved = try? String(contentsOf: fallbackFile, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines),
       !saved.isEmpty { return saved }
    for id in ["com.google.Chrome", "com.apple.Safari"] where NSWorkspace.shared.urlForApplication(withBundleIdentifier: id) != nil {
      return id
    }
    return "com.apple.Safari"
  }

  static func forward(_ url: URL) {
    guard let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: fallbackID)
            ?? NSWorkspace.shared.urlForApplication(withBundleIdentifier: "com.apple.Safari") else {
      log("no browser to pass \(url) to"); return
    }
    NSWorkspace.shared.open([url], withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration())
  }

  static func frontRexSession() -> String? {
    guard let win = Tracker.rexWindows().rex.first else { return nil }
    guard let data = Rex.run(["ls", "--json"]),
          let o = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
          let sessions = o["sessions"] as? [[String: Any]] else { return nil }
    let match = sessions.filter { s in
      guard let l = s["label"] as? String, !l.isEmpty else { return false }
      return win.name == l || win.name.hasSuffix(" - \(l)")
    }.max { ($0["label"] as? String ?? "").count < ($1["label"] as? String ?? "").count }
    return match?["session_id"] as? String
  }

  static func openInRex(_ url: URL) {
    let pane = Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/rexweb-pane").path
    Rex.queue.async {
      var args = config.linkTarget == "tab" ? ["run"] : ["split", "--split=right"]
      if let s = frontRexSession() { args += ["-s", s] }
      args += ["--shell=none", "--label", "browser", "--", "env", "REXWEB_FOCUS=true", pane, url.absoluteString]
      if Rex.run(args) == nil { DispatchQueue.main.async { forward(url) } }
    }
  }

  static func makeDefault(_ on: Bool, done: @escaping (String?) -> Void) {
    let probe = URL(string: "https://example.com")!
    let target: URL
    if on {
      if let current = NSWorkspace.shared.urlForApplication(toOpen: probe),
         let id = Bundle(url: current)?.bundleIdentifier, id != selfID {
        try? id.write(to: fallbackFile, atomically: true, encoding: .utf8)
      }
      target = Bundle.main.bundleURL
    } else {
      guard let app = NSWorkspace.shared.urlForApplication(withBundleIdentifier: fallbackID) else { return done("no browser to restore") }
      target = app
    }
    let wanted = Bundle(url: target)?.bundleIdentifier
    let check = { (err: Error?) in
      DispatchQueue.main.async {
        let now = ["http", "https"].map { NSWorkspace.shared.urlForApplication(toOpen: URL(string: "\($0)://example.com")!).flatMap { Bundle(url: $0)?.bundleIdentifier } }
        done(now.allSatisfy { $0 == wanted } ? nil : (err?.localizedDescription ?? "macOS didn't change the default browser"))
      }
    }
    NSWorkspace.shared.setDefaultApplication(at: target, toOpenURLsWithScheme: "http") { _ in
      NSWorkspace.shared.setDefaultApplication(at: target, toOpenURLsWithScheme: "https") { check($0) }
    }
  }
}

final class App: NSObject, NSApplicationDelegate {
  static let shared = App()
  var panels: [String: Panel] = [:]
  // elements the person picked with React Grab, newest last
  var picks: [[String: Any]] = []
  var pickSeq = 0
  // notes: only wait for a batch of notes (`rexweb annotate`), not a single pick
  struct PickWaiter { let key: Int, id: String?, since: Int, notes: Bool, done: () -> Void }
  var pickWaiters: [PickWaiter] = []
  var waiterKey = 0
  var noteBatch = 0
  static let pickCap = 50
  static let instance = UUID().uuidString // tells one running RexWeb from another
  static let pickDir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".rexweb/picks")

  /// `notify` false: the caller wakes waiters itself, once a whole batch is in
  func addPick(_ raw: [String: Any], from p: Panel, batch: Int? = nil, notify: Bool = true, done: (([String: Any]) -> Void)? = nil) {
    pickSeq += 1
    let seq = pickSeq
    let content = (raw["content"] as? String) ?? ""
    var e: [String: Any] = [
      "seq": seq, "time": Int(Date().timeIntervalSince1970 * 1000), "pane": p.id,
      "url": String(((raw["url"] as? String) ?? "").prefix(2000)), "title": String(((raw["title"] as? String) ?? "").prefix(200)),
      "content": content.count > 20000 ? String(content.prefix(20000)) + "…" : content,
      "source": ((raw["source"] as? String).map { String($0.prefix(500)) }) ?? NSNull(),
      "component": ((raw["component"] as? String).map { String($0.prefix(200)) }) ?? NSNull(),
      "selectors": ((raw["selectors"] as? [Any]) ?? []).compactMap { ($0 as? String).map { String($0.prefix(500)) } },
    ]
    if let c = raw["comment"] as? String, !c.isEmpty { e["comment"] = String(c.prefix(5000)) }
    if let batch { e["batch"] = batch }
    // crop around the picked elements: their union, padded, inside the view
    var box = CGRect.null
    for r in (raw["rects"] as? [[String: Any]]) ?? [] {
      let n = { (k: String) in (r[k] as? NSNumber)?.doubleValue ?? 0 }
      box = box.union(CGRect(x: n("x"), y: n("y"), width: n("w"), height: n("h")))
    }
    let zoom = p.web.pageZoom * p.web.magnification
    let crop = box.isNull ? CGRect.null
      : CGRect(x: box.minX * zoom, y: box.minY * zoom, width: box.width * zoom, height: box.height * zoom)
          .insetBy(dx: -8, dy: -8).intersection(p.web.bounds)
    let finish = {
      self.picks.append(e)
      if self.picks.count > App.pickCap {
        for old in self.picks.prefix(self.picks.count - App.pickCap) {
          if let f = old["screenshot"] as? String { try? FileManager.default.removeItem(atPath: f) }
        }
        self.picks.removeFirst(self.picks.count - App.pickCap)
      }
      log("pick \(seq) in pane \(p.id.suffix(6))")
      if notify { self.wakePickWaiters() }
      done?(e)
    }
    guard !crop.isNull, crop.width >= 2, crop.height >= 2 else { return finish() }
    let conf = WKSnapshotConfiguration()
    conf.rect = crop
    p.web.takeSnapshot(with: conf) { img, _ in
      if let img, let tiff = img.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
         let png = rep.representation(using: .png, properties: [:]) {
        try? FileManager.default.createDirectory(at: App.pickDir, withIntermediateDirectories: true)
        let f = App.pickDir.appendingPathComponent("\(p.id.suffix(6))-\(seq).png")
        if (try? png.write(to: f)) != nil { e["screenshot"] = f.path }
      }
      finish()
    }
  }

  func picksAfter(_ since: Int, pane: String?, notes: Bool = false) -> [[String: Any]] {
    picks.filter { ($0["seq"] as? Int ?? 0) > since && (pane == nil || $0["pane"] as? String == pane) && (!notes || $0["batch"] != nil) }
  }

  func wakePickWaiters() {
    let met = { (w: PickWaiter) in !self.picksAfter(w.since, pane: w.id, notes: w.notes).isEmpty }
    let ready = pickWaiters.filter(met)
    pickWaiters.removeAll(where: met)
    ready.forEach { $0.done() }
  }

  /// A batch of notes from the page's Send button. Each note becomes a pick
  /// (with its comment and a screenshot); then the batch goes to whoever
  /// asked for it: a waiting `rexweb annotate`, else the agent's pane through
  /// `rex send`, if one can be confirmed. The page hears back either way.
  func addNotes(_ raw: [String: Any], from p: Panel) {
    let items = ((raw["items"] as? [[String: Any]]) ?? []).prefix(50)
    let answer = { (r: [String: Any]) in self.js(p, "window.__rexwebNotes && window.__rexwebNotes.sent(args.r); return true;", ["r": r]) { _, _ in } }
    guard !items.isEmpty else { return answer(["error": "there were no notes to send"]) }
    noteBatch += 1
    let batch = noteBatch
    var added: [[String: Any]] = []
    let group = DispatchGroup()
    for item in items {
      var r = item
      r["url"] = raw["url"]; r["title"] = raw["title"]
      group.enter()
      addPick(r, from: p, batch: batch, notify: false) { e in added.append(e); group.leave() }
    }
    group.notify(queue: .main) {
      added.sort { ($0["seq"] as? Int ?? 0) < ($1["seq"] as? Int ?? 0) }
      let seqs = added.compactMap { $0["seq"] as? Int }
      log("notes batch \(batch) in pane \(p.id.suffix(6)): picks \(seqs.map(String.init).joined(separator: ","))")
      let pulled = self.pickWaiters.contains { $0.notes && !self.picksAfter($0.since, pane: $0.id, notes: true).isEmpty }
      self.wakePickWaiters()
      if pulled { return answer(["seqs": seqs, "pulled": true]) }
      let message = Notes.message(added, url: raw["url"] as? String ?? "", screenshots: p.server == nil)
      let (agent, server, session, own) = (p.agent, p.server, p.session, p.id)
      Rex.queue.async {
        let found = Notes.findAgent(explicit: agent, session: session, server: server, excluding: own)
        guard let target = found.block else {
          return DispatchQueue.main.async { answer(["seqs": seqs, "reason": found.reason]) }
        }
        let sent = Rex.run(["send", "-b", target, "--submit", message], server: server) != nil
        log("notes batch \(batch) \(sent ? "sent" : "failed to send") to \(target.suffix(6))")
        DispatchQueue.main.async {
          answer(sent ? ["seqs": seqs, "to": String(target.suffix(6))] : ["seqs": seqs, "reason": "rex send to pane \(target.suffix(6)) failed"])
        }
      }
    }
  }
  let tracker = Tracker()
  let server = Server()

  func applicationWillFinishLaunching(_ n: Notification) {
    NSAppleEventManager.shared().setEventHandler(self, andSelector: #selector(handleURLEvent(_:reply:)),
                                                 forEventClass: AEEventClass(kInternetEventClass), andEventID: AEEventID(kAEGetURL))
  }

  @objc func handleURLEvent(_ event: NSAppleEventDescriptor, reply: NSAppleEventDescriptor) {
    guard let raw = event.paramDescriptor(forKeyword: keyDirectObject)?.stringValue, let url = URL(string: raw) else { return }
    let pid = event.attributeDescriptor(forKeyword: keySenderPIDAttr)?.int32Value ?? 0
    let sender = NSRunningApplication(processIdentifier: pid)?.bundleIdentifier ?? ""
    log("link from \(sender.isEmpty ? "pid \(pid)" : sender)")
    if sender.hasPrefix("com.superlogical.rex") { Links.openInRex(url) } else { Links.forward(url) }
  }

  func application(_ sender: NSApplication, open urls: [URL]) {
    urls.forEach { Links.openInRex($0) }
  }

  func applicationDidFinishLaunching(_ n: Notification) {
    // picks live in memory, so screenshots from an earlier run belong to nothing
    try? FileManager.default.removeItem(at: App.pickDir)
    try? FileManager.default.createDirectory(at: Config.dir, withIntermediateDirectories: true)
    _ = Auth.token
    Rex.checkVersion()
    if let e = config.configError { log(e) }
    buildMenu()
    server.start()
    Remotes.start()
    tracker.start()
    NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] e in self?.key(e) == true ? nil : e }
    log("listening on 127.0.0.1:\(config.port)")
  }

  func applicationWillTerminate(_ n: Notification) { Remotes.stopAll() }

  func buildMenu() {
    let main = NSMenu()
    let appItem = NSMenuItem(); main.addItem(appItem)
    let appMenu = NSMenu(); appItem.submenu = appMenu
    appMenu.addItem(withTitle: "Quit RexWeb", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    let editItem = NSMenuItem(); main.addItem(editItem)
    let edit = NSMenu(title: "Edit"); editItem.submenu = edit
    edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
    let redo = edit.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "z")
    redo.keyEquivalentModifierMask = [.command, .shift]
    edit.addItem(.separator())
    edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
    edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
    edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
    edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
    NSApp.mainMenu = main
  }

  var keyPanel: Panel? { panels.values.first { $0.window.isKeyWindow } }

  func key(_ e: NSEvent) -> Bool {
    guard let p = keyPanel else { return false }
    let m = e.modifierFlags.intersection(.deviceIndependentFlagsMask)
    let c = e.charactersIgnoringModifiers?.lowercased() ?? ""
    if m == .command {
      switch c {
      case "l": p.focusURL(); return true
      case "r": p.web.reload(); return true
      case "[": p.web.goBack(); return true
      case "]": p.web.goForward(); return true
      case "=", "+": p.userZoom = min(3, p.userZoom + 0.1); p.layout(); return true
      case "-": p.userZoom = max(0.3, p.userZoom - 0.1); p.layout(); return true
      case "0": p.userZoom = 1; p.layout(); return true
      case "w": Rex.async(["block", "close", p.id], server: p.server); return true
      default: break
      }
    }
    if m == [.command, .shift], c == "r" { p.web.reloadFromOrigin(); return true }
    if m == [.command, .shift], c == "b" { openPane(beside: p.id, session: p.session, server: p.server, url: ""); return true }
    if m == [.control, .option] || m == [.control, .option, .function] || m == [.control, .option, .numericPad, .function] {
      let dir: String? = [123: "left", 124: "right", 125: "down", 126: "up"][Int(e.keyCode)]
      if let dir { returnToRex(p, focus: dir); return true }
    }
    if m == [.control, .option], c == "`" { returnToRex(p, focus: nil); return true }
    return false
  }

  func returnToRex(_ p: Panel, focus dir: String?) {
    p.focusedInRex = true
    activateRex()
    if let dir { Rex.async(["focus", "-s", p.session, "-b", p.id, dir], server: p.server) }
  }

  func activateRex() {
    _ = NSRunningApplication.runningApplications(withBundleIdentifier: "com.superlogical.rex").first?.activate()
      ?? NSWorkspace.shared.runningApplications.first { $0.localizedName?.hasPrefix("Rex") == true && $0.activationPolicy == .regular }?.activate()
  }

  func focus(_ p: Panel) {
    p.lastActive = Date()
    guard p.visible else { p.pendingFocus = true; return }
    NSApp.activate(ignoringOtherApps: true)
    p.window.makeKey()
    p.window.makeFirstResponder(p.web)
    if p.focusURLWhenShown { p.focusURLWhenShown = false; p.focusURL() }
  }

  func closePanel(_ id: String) {
    guard let p = panels.removeValue(forKey: id) else { return }
    p.close()
  }

  func openPane(beside id: String, session: String, server: String? = nil, url: String) {
    // On a remote, rexweb-pane is the copy `rexweb remote add` put in ~/.rexweb there.
    let pane = server == nil
      ? ["env", "REXWEB_FOCUS=true", Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/rexweb-pane").path, url]
      : ["/bin/sh", "-c", "REXWEB_FOCUS=true exec \"$HOME/.rexweb/rexweb-pane\" \"$1\"", "sh", url]
    Rex.async(["split", "-s", session, "-b", id, "--split=right", "--shell=none", "--label", "browser", "--"] + pane, server: server)
  }

  func resolve(_ raw: Any?) -> Panel? {
    let s = (raw as? String) ?? ""
    if s.isEmpty { return panels.values.max { $0.lastActive < $1.lastActive } }
    if let p = panels[s] { return p }
    let m = panels.values.filter { $0.id.hasSuffix(s) || $0.lastLabel.localizedCaseInsensitiveContains(s) }
    return m.count == 1 ? m[0] : nil
  }

  func js(_ p: Panel, _ body: String, _ args: [String: Any], _ done: @escaping (Any?, String?) -> Void) {
    p.web.callAsyncJavaScript(body, arguments: ["args": args], in: nil, in: .page) { r in
      switch r {
      case .success(let v): done(v, nil)
      case .failure(let e): done(nil, (e as NSError).userInfo["WKJavaScriptExceptionMessage"] as? String ?? e.localizedDescription)
      }
    }
  }

  func handle(path: String, input: [String: Any], reply: @escaping (Int, Any) -> Void) {
    let ok = { (v: Any) in reply(200, v) }
    let fail = { (s: String) in reply(400, ["error": s]) }
    let route = path.split(separator: "?").first.map(String.init) ?? path

    switch route {
    case "/health":
      let wins = Tracker.rexWindows().rex
      return ok([
        "ok": true, "pid": ProcessInfo.processInfo.processIdentifier, "panels": panels.count,
        "version": Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "",
        "port": config.port, "rex_bin": config.rexBin, "rex_version": orNull(Rex.version),
        "rex_windows": wins.count,
        "window_names": wins.isEmpty ? NSNull() as Any : wins.contains { !$0.name.isEmpty } as Any,
        "config_error": orNull(config.configError),
      ])
    case "/remotes":
      return ok(["instance": App.instance, "remotes": Remotes.links.map { l in
        ["host": l.remote.host, "port": l.remote.port, "state": l.state.rawValue, "detail": l.detail] as [String: Any]
      }])
    case "/place":
      guard let id = input["id"] as? String else { return fail("id required") }
      Rex.queue.async {
        let at = Remotes.place(block: id)
        DispatchQueue.main.async { ok(["id": id, "shows": at.shows, "owns": at.owns]) }
      }
      return
    case "/list":
      return ok(["panels": panels.values.sorted { $0.lastActive > $1.lastActive }.map { $0.info() }])
    case "/register":
      guard let id = input["id"] as? String else { return fail("id required") }
      if let p = panels[id] { return ok(p.info()) }
      // Find the block's session and server: the local one, or a remote.
      Rex.queue.async {
        let given = (input["session"] as? String) ?? ""
        let found = (given.isEmpty || !config.remotes.isEmpty) ? Remotes.locate(block: id) : nil
        guard let session = found?.session ?? (given.isEmpty ? nil : given) else {
          return DispatchQueue.main.async { fail("no Rex server has block \(id)") }
        }
        let server = found?.server
        DispatchQueue.main.async {
          if let p = self.panels[id] { return ok(p.info()) }
          let p = Panel(id: id, session: session, server: server)
          self.panels[id] = p
          self.tracker.refresh(session)
          if let url = input["url"] as? String, !url.isEmpty { p.load(url) }
          log("pane \(id.suffix(6)) registered" + (server.map { " on \($0)" } ?? ""))
          let url = input["url"] as? String ?? ""
          if input["focus"] as? Bool == true {
            p.focusURLWhenShown = url.isEmpty
            self.focus(p)
          }
          ok(p.info())
        }
      }
      return
    case "/close":
      guard let id = input["id"] as? String else { return fail("id required") }
      closePanel(id)
      return ok(["closed": id])
    case "/cookies":
      let list = input["cookies"] as? [[String: Any]] ?? []
      var n = 0
      let group = DispatchGroup()
      for item in list {
        var props: [HTTPCookiePropertyKey: Any] = [.name: item["name"] as? String ?? "", .value: item["value"] as? String ?? "",
                                                   .domain: item["domain"] as? String ?? "", .path: item["path"] as? String ?? "/"]
        if item["secure"] as? Bool == true { props[.secure] = "TRUE" }
        if let x = (item["expires"] as? NSNumber)?.doubleValue, x > 0 { props[.expires] = Date(timeIntervalSince1970: x) }
        if let c = HTTPCookie(properties: props) {
          group.enter(); n += 1
          Panel.store.httpCookieStore.setCookie(c) { group.leave() }
        }
      }
      group.notify(queue: .main) { ok(["set": n]) }
      return
    case "/links":
      let current = NSWorkspace.shared.urlForApplication(toOpen: URL(string: "https://example.com")!).flatMap { Bundle(url: $0)?.bundleIdentifier } ?? ""
      return ok(["default": current, "on": current == Links.selfID, "fallback": Links.fallbackID])
    case "/default-browser":
      let on = input["on"] as? Bool ?? true
      Links.makeDefault(on) { err in
        err == nil ? ok(["default": on ? Links.selfID : Links.fallbackID, "fallback": Links.fallbackID]) : fail(err!)
      }
      return
    case "/picks":
      var pane: String? = nil
      if let raw = input["id"] as? String, !raw.isEmpty {
        guard let p = resolve(raw) else { return fail("no single pane matches \(raw)") }
        pane = p.id
      }
      let since = (input["since"] as? NSNumber)?.intValue ?? 0
      let wait = (input["wait"] as? NSNumber)?.doubleValue ?? 0
      let limit = max(1, (input["limit"] as? NSNumber)?.intValue ?? 20)
      let notes = input["notes"] as? Bool ?? false
      let answer = {
        var list = self.picksAfter(since, pane: pane, notes: notes)
        let more = max(0, list.count - limit)
        if more > 0 { list = Array(list.suffix(limit)) }
        if input["clear"] as? Bool == true {
          for e in self.picks { if let f = e["screenshot"] as? String { try? FileManager.default.removeItem(atPath: f) } }
          self.picks = []
        }
        ok(["entries": list, "omitted": more, "next": self.pickSeq])
      }
      if wait <= 0 || !picksAfter(since, pane: pane, notes: notes).isEmpty { return answer() }
      var replied = false
      let once = { if !replied { replied = true; answer() } }
      waiterKey += 1
      let key = waiterKey
      pickWaiters.append(PickWaiter(key: key, id: pane, since: since, notes: notes, done: once))
      DispatchQueue.main.asyncAfter(deadline: .now() + wait) {
        // gone from the list, or a later Send would think someone is still waiting
        self.pickWaiters.removeAll { $0.key == key }
        once()
      }
      return
    case "/cookies/import":
      let domains = input["domains"] as? [String] ?? []
      let profile = input["profile"] as? String
      Rex.queue.async {
        do {
          let (cookies, skipped) = try ChromeCookies.read(profile: profile, domains: domains)
          DispatchQueue.main.async {
            let group = DispatchGroup()
            for c in cookies { group.enter(); Panel.store.httpCookieStore.setCookie(c) { group.leave() } }
            group.notify(queue: .main) {
              let reloadIDs = input["reload"] as? Bool == true ? self.panels.values.map { p in p.web.reload(); return p.id } : []
              ok(["imported": cookies.count, "skipped": skipped, "reloaded": reloadIDs])
            }
          }
        } catch {
          DispatchQueue.main.async { fail(error.localizedDescription) }
        }
      }
      return
    default: break
    }

    guard let p = resolve(input["id"]) else {
      return fail(panels.isEmpty ? "no browser panes; open one with `rexweb open URL`" : "no single pane matches \(input["id"] ?? "")")
    }
    if route != "/info" { p.lastActive = Date() }

    if ["/click", "/type", "/press"].contains(route), !p.visible {
      func retry(_ left: Int) {
        if p.visible { return handle(path: path, input: input, reply: reply) }
        if left == 0 {
          return fail("this pane isn't on screen, so it can't take clicks or typing. Show its Rex window and try again. eval, snapshot, and screenshot still work.")
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { retry(left - 1) }
      }
      return retry(12)
    }
    switch route {
    case "/info":
      ok(p.info())
    case "/loaded":
      var replied = false
      let timeout = (input["timeout"] as? NSNumber)?.doubleValue ?? 30
      DispatchQueue.main.asyncAfter(deadline: .now() + timeout) {
        if !replied { replied = true; reply(408, ["error": "the page was still loading after \(Int(timeout))s", "url": p.url]) }
      }
      p.waitForLoad { err in
        guard !replied else { return }
        replied = true
        err == nil ? ok(p.info()) : reply(502, ["error": err!, "url": p.url])
      }
    case "/nav", "/open":
      guard let url = input["url"] as? String else { return fail("url required") }
      p.load(url) { err in
        let e = err ?? p.refusedError
        e == nil ? ok(p.info()) : reply(502, ["error": e!, "url": url])
      }
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) {
        if !p.web.isLoading, let e = p.refusedError { p.finishWaiters(e) }
      }
    case "/console", "/network":
      let isNet = route == "/network"
      let since = (input["since"] as? NSNumber)?.intValue ?? 0
      var list = (isNet ? p.networkLog : p.consoleLog).filter { ($0["seq"] as? Int ?? 0) > since }
      if isNet, input["failed"] as? Bool == true { list = list.filter(Panel.isFailure) }
      if !isNet, let level = input["level"] as? String, !level.isEmpty {
        let keep: Set<String> = level == "error" ? ["error"] : level == "warn" ? ["error", "warn"] : [level]
        list = list.filter { keep.contains($0["level"] as? String ?? "") }
      }
      let limit = max(1, (input["limit"] as? NSNumber)?.intValue ?? 200)
      let more = max(0, list.count - limit)
      if more > 0 { list = Array(list.suffix(limit)) }
      if input["clear"] as? Bool == true { if isNet { p.networkLog = [] } else { p.consoleLog = [] } }
      ok(["id": p.id, "url": p.url, "entries": list, "omitted": more, "next": p.logSeq])
    case "/grab":
      guard JS.grab != nil else { return fail("React Grab isn't bundled with this RexWeb. Reinstall rexweb.") }
      let on = input["on"] as? Bool ?? true
      js(p, "const g = window.__rexwebGrab; if (!g) return false; \(on ? "g.activate()" : "g.deactivate()"); return true;", [:]) { v, e in
        if let e { return fail(e) }
        guard v as? Bool == true else {
          return fail("React Grab isn't running on this page. RexWeb loads it on localhost, 127.0.0.1, *.localhost and file pages; reload the page if it was open before RexWeb restarted.")
        }
        ok(p.info())
      }
    case "/annotate":
      guard JS.grab != nil else { return fail("React Grab isn't bundled with this RexWeb. Reinstall rexweb.") }
      if let to = input["to"] as? String, !to.isEmpty { p.agent = to }
      js(p, "const n = window.__rexwebNotes; if (!n) return false; n.open(); return true;", [:]) { v, e in
        if let e { return fail(e) }
        guard v as? Bool == true else {
          return fail("React Grab isn't running on this page. RexWeb loads it on localhost, 127.0.0.1, *.localhost and file pages; reload the page if it was open before RexWeb restarted.")
        }
        ok(p.info())
      }
    case "/viewport":
      let ua = input["user_agent"] as? String ?? ""
      if input["reset"] as? Bool == true {
        p.viewport = nil
      } else {
        guard let w = (input["width"] as? NSNumber)?.doubleValue, w >= 100, w <= 8000 else { return fail("width must be 100 to 8000") }
        let h = (input["height"] as? NSNumber)?.doubleValue
        if let h, h < 100 || h > 8000 { return fail("height must be 100 to 8000") }
        p.viewport = (CGFloat(w), h.map { CGFloat($0) })
      }
      p.layout()
      // a new user agent only reaches the server on the next load
      let newUA: String? = ua.isEmpty ? nil : ua
      if p.web.customUserAgent != newUA && !(newUA == nil && (p.web.customUserAgent ?? "").isEmpty) {
        p.web.customUserAgent = newUA
        p.web.reload()
        return p.waitForLoad { _ in ok(p.info()) }
      }
      // let the page reflow before the caller takes a screenshot
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { ok(p.info()) }
    case "/record":
      switch input["action"] as? String ?? "status" {
      case "start":
        if let r = p.recorder, r.timer != nil { return fail("this pane is already recording; stop it first") }
        let fps = min(30, max(1, (input["fps"] as? NSNumber)?.doubleValue ?? 10))
        let maxSeconds = min(1800, max(1, (input["max_seconds"] as? NSNumber)?.doubleValue ?? 300))
        do {
          let r = try Recorder(pane: p.id, fps: fps, maxSeconds: maxSeconds)
          p.recorder = r
          js(p, JS.grabToolbar, ["hide": true]) { _, _ in r.start(p.web) }
          ok(["recording": true, "fps": fps, "max_seconds": maxSeconds, "dir": r.dir.path])
        } catch { fail(error.localizedDescription) }
      case "stop":
        guard let r = p.recorder else { return fail("this pane isn't recording. Start with: rexweb record start") }
        p.recorder = nil
        js(p, JS.grabToolbar, ["hide": false]) { _, _ in }
        r.finish { ok($0) }
      default:
        guard let r = p.recorder else { return ok(["recording": false]) }
        ok(["recording": r.timer != nil, "frames": r.frames.count, "seconds": (Date().timeIntervalSince(r.started) * 10).rounded() / 10,
            "fps": r.fps, "stopped": orNull(r.stoppedBecause)])
      }
    case "/appearance":
      switch input["mode"] as? String ?? "" {
      case "dark": p.web.appearance = NSAppearance(named: .darkAqua)
      case "light": p.web.appearance = NSAppearance(named: .aqua)
      case "auto": p.web.appearance = nil
      default: return fail("mode must be dark, light, or auto")
      }
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { ok(p.info()) }
    case "/back": p.web.goBack(); p.waitForLoad { _ in ok(p.info()) }
    case "/forward": p.web.goForward(); p.waitForLoad { _ in ok(p.info()) }
    case "/reload": p.web.reload(); p.waitForLoad { _ in ok(p.info()) }
    case "/focus": focus(p); ok(p.info())
    case "/eval":
      let code = input["js"] as? String ?? ""
      // trying statements as an expression raises a SyntaxError that the page
      // sees as a bare "Script error."; keep it out of the console log
      p.muteScriptErrorUntil = Date().addingTimeInterval(1)
      js(p, JS.evaluate(code, asExpression: true), [:]) { v, e in
        guard let e else { return ok(["value": v ?? NSNull()]) }
        if !e.contains("SyntaxError") && !e.contains("Unexpected") { return fail(e) }
        self.js(p, JS.evaluate(code, asExpression: false), [:]) { v, e in e == nil ? ok(["value": v ?? NSNull()]) : fail(e!) }
      }
    case "/snapshot":
      let args: [String: Any] = ["max": input["max"] ?? 400, "textMax": input["text_max"] ?? 6000]
      func attempt(_ left: Int) {
        js(p, JS.snapshot, args) { v, e in
          if let e { return fail(e) }
          if v == nil || v is NSNull, left > 0 {
            return DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { attempt(left - 1) }
          }
          guard let v, !(v is NSNull) else { return fail("the page changed while it was read. Run snapshot again.") }
          var out = v as? [String: Any] ?? [:]
          out["url"] = p.url // the page may know itself by a forward's port
          ok(out)
        }
      }
      attempt(10)
    case "/click":
      js(p, JS.resolve, ["target": input["target"] as? String ?? ""]) { v, e in
        guard e == nil, let d = v as? [String: Any] else { return fail(e ?? "resolve failed") }
        if let err = d["error"] as? String { return fail(err) }
        let x = (d["x"] as? NSNumber)?.doubleValue ?? 0, y = (d["y"] as? NSNumber)?.doubleValue ?? 0
        if config.showActions {
          let name = (d["name"] as? String).flatMap { $0.isEmpty ? nil : "“\($0)”" } ?? (d["tag"] as? String ?? "")
          self.js(p, JS.show, ["rect": d["rect"] ?? NSNull(), "x": x, "y": y, "label": "click \(name)"]) { _, _ in }
        }
        self.nativeClick(p, x: x, y: y)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { p.waitForLoad { _ in ok(p.info()) } }
      }
    case "/type":
      if config.showActions {
        let text = input["text"] as? String ?? ""
        let shown = text.count > 40 ? String(text.prefix(40)) + "…" : text
        let target = input["target"] as? String ?? ""
        js(p, JS.show, ["target": target.isEmpty ? NSNull() : target, "label": "type “\(shown)”", "ms": 1500]) { _, _ in }
      }
      js(p, JS.fill, ["target": input["target"] as? String ?? "", "text": input["text"] as? String ?? "",
                     "clear": input["clear"] as? Bool ?? false, "submit": input["submit"] as? Bool ?? false]) { v, e in
        guard e == nil else { return fail(e!) }
        if let d = v as? [String: Any], let err = d["error"] as? String { return fail(err) }
        if let d = v as? [String: Any], d["native"] as? Bool == true {
          p.window.makeFirstResponder(p.web)
          p.web.insertText(input["text"] as? String ?? "")
          if input["submit"] as? Bool == true { _ = self.nativeKey(p, "enter") }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { p.waitForLoad { _ in ok(p.info()) } }
      }
    case "/press":
      guard let k = input["key"] as? String else { return fail("key required") }
      if config.showActions { js(p, JS.show, ["label": "press \(k)"]) { _, _ in } }
      if nativeKey(p, k) { ok(["pressed": k]) } else { fail("unknown key \(k)") }
    case "/shot":
      let path = (input["path"] as? String) ?? NSTemporaryDirectory() + "rexweb-\(p.id.suffix(6))-\(Int(Date().timeIntervalSince1970)).png"
      guard path.lowercased().hasSuffix(".png") else { return fail("screenshot path must end in .png") }
      js(p, JS.hideShow + JS.grabToolbar, ["hide": true]) { _, _ in p.web.takeSnapshot(with: nil) { img, err in
        if p.recorder?.timer == nil { self.js(p, JS.grabToolbar, ["hide": false]) { _, _ in } }
        guard let img, let tiff = img.tiffRepresentation, let rep = NSBitmapImageRep(data: tiff),
              let png = rep.representation(using: .png, properties: [:]) else { return fail(err?.localizedDescription ?? "snapshot failed") }
        // for a CLI on another machine, which can't read a file here
        if input["inline"] as? Bool == true { return ok(["png": png.base64EncodedString(), "width": rep.pixelsWide, "height": rep.pixelsHigh]) }
        do { try png.write(to: URL(fileURLWithPath: path)); ok(["path": path, "width": rep.pixelsWide, "height": rep.pixelsHigh]) }
        catch { fail(error.localizedDescription) }
      } }
    case "/wait":
      let deadline = Date().addingTimeInterval((input["timeout"] as? NSNumber)?.doubleValue ?? 15)
      let args: [String: Any] = ["selector": input["selector"] as? String ?? "", "text": input["text"] as? String ?? ""]
      func poll() {
        js(p, JS.exists, args) { v, _ in
          if v as? Bool == true { return ok(p.info()) }
          if Date() > deadline { return reply(408, ["error": "timed out"]) }
          DispatchQueue.main.asyncAfter(deadline: .now() + 0.1, execute: poll)
        }
      }
      p.waitForLoad { err in
        if let err { return reply(502, ["error": err, "url": p.url]) }
        poll()
      }
    default:
      reply(404, ["error": "unknown route \(route)"])
    }
  }

  func nativeClick(_ p: Panel, x: Double, y: Double) {
    let zoom = p.web.pageZoom * p.web.magnification
    let pt = p.web.convert(NSPoint(x: x * zoom, y: y * zoom), to: nil)
    let t = ProcessInfo.processInfo.systemUptime
    for (type, dt) in [(NSEvent.EventType.leftMouseDown, 0.0), (.leftMouseUp, 0.03)] {
      if let ev = NSEvent.mouseEvent(with: type, location: pt, modifierFlags: [], timestamp: t + dt,
                                     windowNumber: p.window.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1) {
        p.window.sendEvent(ev)
      }
    }
  }

  func nativeKey(_ p: Panel, _ name: String) -> Bool {
    let keys: [String: (UInt16, String)] = [
      "enter": (36, "\r"), "return": (36, "\r"), "tab": (48, "\t"), "escape": (53, "\u{1b}"), "esc": (53, "\u{1b}"),
      "backspace": (51, "\u{7f}"), "delete": (117, "\u{f728}"), "space": (49, " "),
      "up": (126, "\u{f700}"), "down": (125, "\u{f701}"), "left": (123, "\u{f702}"), "right": (124, "\u{f703}"),
      "home": (115, "\u{f729}"), "end": (119, "\u{f72b}"), "pageup": (116, "\u{f72c}"), "pagedown": (121, "\u{f72d}"),
    ]
    guard let (code, chars) = keys[name.lowercased()] else { return false }
    if p.window.firstResponder == nil || p.window.firstResponder === p.window { p.window.makeFirstResponder(p.web) }
    let t = ProcessInfo.processInfo.systemUptime
    for type in [NSEvent.EventType.keyDown, .keyUp] {
      if let ev = NSEvent.keyEvent(with: type, location: .zero, modifierFlags: [], timestamp: t, windowNumber: p.window.windowNumber,
                                   context: nil, characters: chars, charactersIgnoringModifiers: chars, isARepeat: false, keyCode: code) {
        p.window.sendEvent(ev)
      }
    }
    return true
  }
}

let app = NSApplication.shared
app.delegate = App.shared
app.setActivationPolicy(.accessory)
app.run()
