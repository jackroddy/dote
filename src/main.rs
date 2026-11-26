use anyhow::{bail, Context, Result};
use clap::Parser;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser)]
#[command(
    name = "dote",
    about = "Symlink dotfiles into place",
    after_help = "Tools are named. There is no flag that selects them for you."
)]
struct Args {
    /// Tools to act on, named by their directory under config/
    #[arg(required = true)]
    tools: Vec<String>,

    /// Report the state of every destination and exit
    #[arg(long)]
    status: bool,

    /// Print what would happen without touching the filesystem
    #[arg(long)]
    dry_run: bool,

    /// Replace conflicting paths, moving each aside first
    #[arg(long)]
    force: bool,

    /// Remove the symlinks this tool owns
    #[arg(long)]
    unlink: bool,

    /// Resolve destinations against this directory instead of HOME
    #[arg(long, value_name = "DIR")]
    root: Option<PathBuf>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Manifest {
    /// How this tool is classified.
    //
    // nothing reads it since --tag went. it stays because deny_unknown_fields
    // would otherwise reject every manifest, and because the classification is
    // worth keeping whether or not a selection mechanism uses it
    #[allow(dead_code)]
    #[serde(default)]
    tags: Vec<String>,

    #[serde(default)]
    when: When,
    #[serde(default)]
    links: BTreeMap<String, String>,
    #[serde(default)]
    hooks: Hooks,
}

/// What a tool expects of the machine.
//
// advisory, not a filter. a tool is linked because it was named, and naming
// it is the decision; these only say so when the machine does not look like
// somewhere the tool would run
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct When {
    os: Option<String>,
    distro: Option<String>,
    command: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Hooks {
    post: Option<String>,
}

struct Facts {
    os: &'static str,

    /// Distribution identifiers this machine answers to.
    //
    // ID and ID_LIKE from /etc/os-release, plus "omarchy" when
    // /usr/share/omarchy exists: omarchy reports itself as arch,
    // so there is nothing in os-release to match on
    distros: Vec<String>,
}

impl Facts {
    fn detect() -> Self {
        let os = if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        };

        let mut distros = Vec::new();
        if let Ok(release) = fs::read_to_string("/etc/os-release") {
            for line in release.lines() {
                let Some((key, value)) = line.split_once('=') else {
                    continue;
                };
                if key != "ID" && key != "ID_LIKE" {
                    continue;
                }
                let value = value.trim_matches('"');
                distros.extend(value.split_whitespace().map(str::to_string));
            }
        }
        if Path::new("/usr/share/omarchy").is_dir() {
            distros.push("omarchy".to_string());
        }

        Facts { os, distros }
    }

    fn warnings(&self, when: &When) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(os) = &when.os {
            if os != self.os {
                out.push(format!("expects {os}, this machine is {}", self.os));
            }
        }
        if let Some(distro) = &when.distro {
            if !self.distros.iter().any(|d| d == distro) {
                out.push(format!("expects the {distro} distribution"));
            }
        }
        if let Some(cmd) = &when.command {
            if !on_path(cmd) {
                out.push(format!("{cmd} is not installed"));
            }
        }
        out
    }
}

fn on_path(cmd: &str) -> bool {
    let Ok(path) = std::env::var("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        fs::metadata(dir.join(cmd))
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

#[derive(PartialEq)]
enum State {
    Ok,
    Missing,
    Stale,
    Conflict(String),

    /// The destination resolves into the repo, so nothing may write to it.
    Blocked(PathBuf),
}

impl State {
    fn label(&self) -> String {
        match self {
            State::Ok => "ok".to_string(),
            State::Missing => "missing".to_string(),
            State::Stale => "stale".to_string(),
            State::Conflict(why) => format!("conflict ({why})"),
            State::Blocked(via) => {
                format!("blocked (reached through {})", via.display())
            }
        }
    }
}

struct Entry {
    tool: String,
    src: PathBuf,
    dst: PathBuf,
    shown: String,
    state: State,
}

/// Everything one tool's manifest resolves to on this machine.
struct Plan {
    entries: Vec<Entry>,

    /// Destination roots, for pruning the directories `--unlink` empties.
    roots: Vec<PathBuf>,

    /// Directory symlinks into this tool's own source, left by an older run.
    //
    // shedding one is unlink(2) on a symlink, which detaches the name and
    // never touches what it points at. the source is the repo, and it is
    // what the per-file links are about to be made from
    sheds: Vec<PathBuf>,

    /// Links into this tool's source tree whose target no longer exists.
    //
    // a file deleted from the repo leaves one of these behind, and nothing
    // else finds it: entries come from walking the source, so a destination
    // with no source is never visited
    orphans: Vec<PathBuf>,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("dote: {err:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args = Args::parse();
    let user_home = PathBuf::from(std::env::var("HOME").context("HOME is not set")?);
    let repo = find_repo(&user_home)?;
    let config = repo.join("config");
    let home = match &args.root {
        Some(root) => fs::canonicalize(root)
            .with_context(|| format!("--root {} does not exist", root.display()))?,
        None => user_home,
    };

    let facts = Facts::detect();
    let tools = select(&config, &args.tools)?;

    let mut failures = 0;
    for (name, manifest) in &tools {
        for warning in facts.warnings(&manifest.when) {
            eprintln!("{name:<10} warning: {warning}");
        }

        let plan = plan(&config, name, manifest, &home)?;
        let mut changed = false;

        for shed in &plan.sheds {
            changed |= shed_link(name, shed, args.status, args.dry_run)?;
        }

        for entry in &plan.entries {
            if args.status {
                report(entry);
                continue;
            }
            if args.unlink {
                changed |= unlink(entry, args.dry_run)?;
                continue;
            }
            match apply(entry, args.force, args.dry_run) {
                Ok(did) => changed |= did,
                Err(err) => {
                    eprintln!("{:<10} {:<38} {err:#}", entry.tool, entry.shown);
                    failures += 1;
                }
            }
        }

        for orphan in &plan.orphans {
            changed |= clear_orphan(name, orphan, args.status, args.dry_run)?;
        }

        if args.unlink && !args.dry_run {
            for root in &plan.roots {
                prune_empty(root);
            }
        }

        // a hook acts on the running system, which a link into
        // some other root has not touched
        let sandboxed = args.root.is_some();

        if changed && !args.dry_run && !args.unlink && !sandboxed {
            if let Some(cmd) = &manifest.hooks.post {
                run_hook(name, cmd)?;
            }
        }
    }

    if failures > 0 {
        bail!("{failures} destination(s) left untouched; re-run with --force to replace them");
    }
    Ok(())
}

/// The contents of `~/.config/dote/config.toml`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The dotfiles repo, as an absolute path or one starting with `~/`.
    repo: String,
}

fn find_repo(home: &Path) -> Result<PathBuf> {
    let config_home = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => home.join(".config"),
    };
    let path = config_home.join("dote/config.toml");
    let text = fs::read_to_string(&path).with_context(|| {
        format!(
            "cannot read {}; it needs a line such as repo = \"~/dotfiles\"",
            path.display()
        )
    })?;
    let settings: Settings =
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;

    let repo = match settings.repo.strip_prefix("~/") {
        Some(rest) => home.join(rest),
        None => PathBuf::from(&settings.repo),
    };
    if !repo.is_absolute() {
        bail!("{}: repo must be absolute or start with ~/", path.display());
    }
    if !repo.join("config").is_dir() {
        bail!("{}: repo {} has no config/", path.display(), repo.display());
    }
    Ok(repo)
}

fn select(config: &Path, tools: &[String]) -> Result<Vec<(String, Manifest)>> {
    let mut found: Vec<(String, Manifest)> = Vec::new();

    for name in tools {
        if found.iter().any(|(seen, _)| seen == name) {
            continue;
        }
        if name.is_empty() || name.contains('/') || name.starts_with('.') {
            bail!("not a tool name: {name}");
        }

        let dir = config.join(name);
        if !dir.is_dir() {
            bail!("no such tool: {name}");
        }
        let manifest_path = dir.join("link.toml");
        if !manifest_path.exists() {
            bail!("{name} has no link.toml");
        }
        let text = fs::read_to_string(&manifest_path)
            .with_context(|| format!("reading {}", manifest_path.display()))?;
        let manifest: Manifest = toml::from_str(&text)
            .with_context(|| format!("parsing {}", manifest_path.display()))?;

        found.push((name.clone(), manifest));
    }

    Ok(found)
}

fn plan(config: &Path, tool: &str, manifest: &Manifest, home: &Path) -> Result<Plan> {
    let mut plan = Plan {
        entries: Vec::new(),
        roots: Vec::new(),
        sheds: Vec::new(),
        orphans: Vec::new(),
    };

    for (rel_src, rel_dst) in &manifest.links {
        let src = fs::canonicalize(config.join(tool).join(rel_src))
            .with_context(|| format!("{tool}: no such source: {rel_src}"))?;
        let Some(rest) = rel_dst.strip_prefix("~/") else {
            bail!("{tool}: destination must start with ~/ : {rel_dst}");
        };
        let dst_root = home.join(rest);

        if !src.is_dir() {
            plan.entries.push(Entry {
                tool: tool.to_string(),
                state: classify(&src, &dst_root, config, &plan.sheds),
                shown: rel_dst.clone(),
                src,
                dst: dst_root,
            });
            continue;
        }

        // a directory source links every file under it, with real
        // directories in between, rather than one symlink to the directory.
        // rm -rf through a directory symlink empties the repo; the same
        // command against a tree of file symlinks removes only the links
        // the destination may still be one symlink for the whole directory,
        // which is this program's own earlier output. it goes first, and every
        // path beneath it is then simply missing
        let shed = link_into(&dst_root, &src);
        if let Some(path) = shed.clone() {
            plan.sheds.push(path);
        }

        let mut rels = Vec::new();
        walk_files(&src, Path::new(""), &mut rels)?;

        let shown_root = rel_dst.trim_end_matches('/');
        for rel in rels {
            let dst = dst_root.join(&rel);
            let src = src.join(&rel);
            plan.entries.push(Entry {
                tool: tool.to_string(),
                state: classify(&src, &dst, config, &plan.sheds),
                shown: format!("{shown_root}/{}", rel.display()),
                src,
                dst,
            });
        }

        // walking the destination would walk into the repo while the old
        // link is still there, and there is nothing to sweep behind a
        // directory that is about to go
        if shed.is_none() {
            find_orphans(&src, &dst_root, &mut plan.orphans);
        }
        plan.roots.push(dst_root);
    }

    Ok(plan)
}

fn walk_files(root: &Path, rel: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for name in entry_names(&root.join(rel))? {
        // the manifest describes the linking, it is not part of what gets
        // linked. only at the top, where the manifest lives: a link.toml
        // deeper in a tree belongs to whatever tool put it there
        if rel.as_os_str().is_empty() && name == "link.toml" {
            continue;
        }

        let child_rel = rel.join(&name);
        let meta = fs::symlink_metadata(root.join(&child_rel))?;
        if meta.is_dir() {
            walk_files(root, &child_rel, out)?;
        } else {
            out.push(child_rel);
        }
    }
    Ok(())
}

fn find_orphans(src_root: &Path, dst: &Path, out: &mut Vec<PathBuf>) {
    let Ok(names) = entry_names(dst) else {
        return;
    };
    for name in names {
        let child = dst.join(&name);
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.is_dir() {
            find_orphans(src_root, &child, out);
            continue;
        }
        if !meta.is_symlink() {
            continue;
        }
        if let Ok(target) = fs::read_link(&child) {
            if target.starts_with(src_root) && !target.exists() {
                out.push(child);
            }
        }
    }
}

/// Remove empty directories under `root`, deepest first, then `root` itself.
//
// remove_dir, never remove_dir_all: it refuses a directory that still holds
// anything, so a file left behind by something else stops the walk instead of
// being taken with it
fn prune_empty(root: &Path) {
    let Ok(names) = entry_names(root) else {
        return;
    };
    for name in names {
        let child = root.join(&name);
        if fs::symlink_metadata(&child)
            .map(|m| m.is_dir())
            .unwrap_or(false)
        {
            prune_empty(&child);
        }
    }
    let _ = fs::remove_dir(root);
}

fn classify(src: &Path, dst: &Path, config: &Path, sheds: &[PathBuf]) -> State {
    // a destination under a link about to be shed is missing in all but name
    if sheds.iter().any(|s| dst.starts_with(s)) {
        return State::Missing;
    }

    // while a tool is still linked the old way, as one symlink for the whole
    // directory, every path beneath it resolves into config/. --force at such
    // a path would rename or delete the repo's own file, so this is reported
    // and never acted on
    if let Some(via) = via_repo_link(dst, config) {
        return State::Blocked(via);
    }

    let Ok(meta) = fs::symlink_metadata(dst) else {
        return State::Missing;
    };
    if !meta.file_type().is_symlink() {
        let kind = if meta.is_dir() { "directory" } else { "file" };
        return State::Conflict(format!("real {kind}"));
    }
    match fs::read_link(dst) {
        Ok(target) if target == src => State::Ok,
        Ok(target) if !target.exists() => State::Stale,
        Ok(target) => State::Conflict(format!("symlink to {}", target.display())),
        Err(_) => State::Conflict("unreadable symlink".to_string()),
    }
}

/// `path` or its nearest ancestor that is a symlink into `src`, if any.
fn link_into(path: &Path, src: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        let is_link = fs::symlink_metadata(p)
            .map(|m| m.is_symlink())
            .unwrap_or(false);
        if is_link {
            if let Ok(target) = fs::canonicalize(p) {
                if target == src || target.starts_with(src) {
                    return Some(p.to_path_buf());
                }
            }
        }
        cur = p.parent();
    }
    None
}

/// The ancestor of `dst` that is a symlink leading into the repo, if any.
fn via_repo_link(dst: &Path, config: &Path) -> Option<PathBuf> {
    let mut cur = dst.parent();
    while let Some(dir) = cur {
        let is_link = fs::symlink_metadata(dir)
            .map(|m| m.is_symlink())
            .unwrap_or(false);
        if is_link {
            if let Ok(target) = fs::canonicalize(dir) {
                if target.starts_with(config) {
                    return Some(dir.to_path_buf());
                }
            }
        }
        cur = dir.parent();
    }
    None
}

fn report(entry: &Entry) {
    println!(
        "{:<10} {:<38} {}",
        entry.tool,
        entry.shown,
        entry.state.label()
    );
}

fn apply(entry: &Entry, force: bool, dry_run: bool) -> Result<bool> {
    match &entry.state {
        State::Ok => Ok(false),

        // a stale symlink points at nothing, so replacing it
        // cannot lose data and does not need --force
        State::Missing | State::Stale => {
            if dry_run {
                println!("{:<10} {:<38} would link", entry.tool, entry.shown);
                return Ok(true);
            }
            if entry.state == State::Stale {
                fs::remove_file(&entry.dst)?;
            }
            if let Some(parent) = entry.dst.parent() {
                fs::create_dir_all(parent)?;
            }
            symlink(&entry.src, &entry.dst)
                .with_context(|| format!("linking {}", entry.dst.display()))?;
            println!("{:<10} {:<38} linked", entry.tool, entry.shown);
            Ok(true)
        }

        State::Blocked(via) => bail!(
            "resolves into the repo through {}; remove that symlink first \
             (rm {}, with no trailing slash) and run again",
            via.display(),
            via.display()
        ),

        State::Conflict(why) => {
            if !force {
                bail!("{why}; not replacing");
            }

            // a destination already holding the source's bytes has nothing to
            // preserve, and the backup is not inert where something scans the
            // directory: a skill saved as ~/.claude/skills/<name>.bak.<stamp>
            // is read as a second copy of that skill
            if same_content(&entry.dst, &entry.src) {
                if dry_run {
                    println!(
                        "{:<10} {:<38} would replace an identical copy",
                        entry.tool, entry.shown
                    );
                    return Ok(true);
                }
                fs::remove_file(&entry.dst)?;
                symlink(&entry.src, &entry.dst)
                    .with_context(|| format!("linking {}", entry.dst.display()))?;
                println!(
                    "{:<10} {:<38} linked, identical copy removed",
                    entry.tool, entry.shown
                );
                return Ok(true);
            }

            let backup = backup_path(&entry.dst);
            if dry_run {
                println!(
                    "{:<10} {:<38} would back up to {}",
                    entry.tool,
                    entry.shown,
                    backup.display()
                );
                return Ok(true);
            }
            fs::rename(&entry.dst, &backup)
                .with_context(|| format!("backing up {}", entry.dst.display()))?;
            symlink(&entry.src, &entry.dst)
                .with_context(|| format!("linking {}", entry.dst.display()))?;
            println!(
                "{:<10} {:<38} linked, previous saved as {}",
                entry.tool,
                entry.shown,
                backup.file_name().unwrap().to_string_lossy()
            );
            Ok(true)
        }
    }
}

fn unlink(entry: &Entry, dry_run: bool) -> Result<bool> {
    if entry.state != State::Ok {
        println!(
            "{:<10} {:<38} not ours, left alone",
            entry.tool, entry.shown
        );
        return Ok(false);
    }
    if dry_run {
        println!("{:<10} {:<38} would unlink", entry.tool, entry.shown);
        return Ok(true);
    }
    fs::remove_file(&entry.dst)?;
    println!("{:<10} {:<38} unlinked", entry.tool, entry.shown);
    Ok(true)
}

fn shed_link(tool: &str, path: &Path, status: bool, dry_run: bool) -> Result<bool> {
    let shown = path.display().to_string();
    if status {
        println!("{tool:<10} {shown:<38} old directory link, to be replaced");
        return Ok(false);
    }
    if dry_run {
        println!("{tool:<10} {shown:<38} would remove an old directory link");
        return Ok(true);
    }
    fs::remove_file(path).with_context(|| format!("removing {shown}"))?;
    println!("{tool:<10} {shown:<38} old directory link removed");
    Ok(true)
}

fn clear_orphan(tool: &str, path: &Path, status: bool, dry_run: bool) -> Result<bool> {
    let shown = path.display().to_string();
    if status {
        println!("{tool:<10} {shown:<38} orphan (source is gone)");
        return Ok(false);
    }
    if dry_run {
        println!("{tool:<10} {shown:<38} would remove, source is gone");
        return Ok(true);
    }
    fs::remove_file(path).with_context(|| format!("removing {shown}"))?;
    println!("{tool:<10} {shown:<38} removed, source is gone");
    Ok(true)
}

/// Whether two files hold the same bytes.
//
// a symlink or a directory on either side answers false: this decides whether
// a backup can be skipped, so anything it cannot compare exactly has to answer
// that it cannot
fn same_content(a: &Path, b: &Path) -> bool {
    let (Ok(am), Ok(bm)) = (fs::symlink_metadata(a), fs::symlink_metadata(b)) else {
        return false;
    };
    if !am.is_file() || !bm.is_file() {
        return false;
    }
    matches!((fs::read(a), fs::read(b)), (Ok(x), Ok(y)) if x == y)
}

fn entry_names(dir: &Path) -> Result<Vec<std::ffi::OsString>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        names.push(entry?.file_name());
    }
    names.sort();
    Ok(names)
}

fn backup_path(dst: &Path) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut name = dst.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".bak.{stamp}"));
    dst.with_file_name(name)
}

fn run_hook(tool: &str, cmd: &str) -> Result<()> {
    println!("{tool:<10} hook: {cmd}");
    let status = Command::new("sh").arg("-c").arg(cmd).status()?;
    if !status.success() {
        bail!("{tool}: hook failed: {cmd}");
    }
    Ok(())
}
