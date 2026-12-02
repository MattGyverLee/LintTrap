//! Find git worktrees whose work is already merged, and remove them with git itself.
//!
//! A worktree counts as merged when its branch is in the repo's default branch, or when a merged
//! GitHub pull request (asked with `gh`) holds its current commit. Any git or gh error counts as
//! "not merged". Worktrees with uncommitted or untracked changes, locked, detached or bare ones,
//! and the repo's own folder are never removed. Removal is `git worktree remove`, without --force
//! except for worktrees with submodules (git requires it), whose submodules LintTrap checks itself
//! first: no changes, no commits that are on no remote. Branches are left alone.

use crate::safety::Guard;
use crate::scan::{is_link, is_placeholder, strip_prefix_ci};
use crate::sys;
use std::collections::HashMap;
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Folders not worth walking into when looking for repos.
const SKIP_DIRS: &[&str] = &["node_modules", "target", ".venv", "venv", "__pycache__", "$RECYCLE.BIN", "System Volume Information"];

/// Folders under `roots`, up to `depth` levels down, that hold a `.git` folder (a repo's main
/// folder). Never follows links, never opens cloud placeholders, and does not walk into repos.
pub fn find_repos(roots: &[PathBuf], depth: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for r in roots {
        walk(r, depth, &mut out);
    }
    out.sort();
    out.dedup();
    out
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if fs::symlink_metadata(dir.join(".git")).is_ok_and(|md| md.is_dir()) {
        out.push(dir.to_path_buf());
        return;
    }
    if depth == 0 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let (Ok(md), Ok(ft)) = (e.metadata(), e.file_type()) else { continue };
        let attrs = md.file_attributes();
        if !md.is_dir() || is_link(attrs, &ft) || is_placeholder(attrs) {
            continue;
        }
        let name = e.file_name();
        if SKIP_DIRS.iter().any(|s| s.eq_ignore_ascii_case(&name.to_string_lossy())) {
            continue;
        }
        walk(&e.path(), depth - 1, out);
    }
}

/// One entry of `git worktree list --porcelain`.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Entry {
    pub path: PathBuf,
    pub head: String,
    pub branch: Option<String>,
    pub bare: bool,
    pub detached: bool,
    pub locked: bool,
    pub prunable: bool,
}

pub fn parse_porcelain(text: &str) -> Vec<Entry> {
    let mut v = Vec::new();
    let mut cur: Option<Entry> = None;
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("worktree ") {
            v.extend(cur.take());
            cur = Some(Entry { path: PathBuf::from(p.replace('/', "\\")), ..Default::default() });
            continue;
        }
        let Some(e) = cur.as_mut() else { continue };
        if let Some(h) = line.strip_prefix("HEAD ") {
            e.head = h.to_string();
        } else if let Some(b) = line.strip_prefix("branch ") {
            e.branch = Some(b.strip_prefix("refs/heads/").unwrap_or(b).to_string());
        } else if line == "bare" {
            e.bare = true;
        } else if line == "detached" {
            e.detached = true;
        } else if line == "locked" || line.starts_with("locked ") {
            e.locked = true;
        } else if line == "prunable" || line.starts_with("prunable ") {
            e.prunable = true;
        }
    }
    v.extend(cur);
    v
}

/// What is known about one worktree, gathered from git and gh.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    pub is_main: bool,
    pub bare: bool,
    pub detached: bool,
    pub locked: bool,
    pub prunable: bool,
    /// None when `git status` failed.
    pub dirty: Option<bool>,
    pub on_default: bool,
    /// The branch tip is in the default branch.
    pub in_default: bool,
    /// Nothing was committed on the branch since it was made (its reflog has one entry), or its tip is
    /// the default branch's tip. Such a branch looks merged, but is more likely new work not started.
    pub no_commits: bool,
    /// A merged pull request that holds the branch's current commit.
    pub merged_pr: Option<u64>,
    /// A merged pull request from the same branch name that does not hold its current commit.
    pub other_pr: Option<u64>,
    /// Why something in its submodules would be lost.
    pub submodule_problem: Option<String>,
}

/// Ok(how it was merged) when the worktree may be removed, Err(why not) otherwise.
pub fn classify(f: &Facts, default: &str) -> Result<String, String> {
    if f.is_main {
        return Err("the repo's own folder".into());
    }
    if f.bare {
        return Err("bare".into());
    }
    if f.prunable {
        return Err("its folder is gone (git worktree prune clears the entry)".into());
    }
    if f.locked {
        return Err("locked".into());
    }
    if f.detached {
        return Err("detached HEAD, no branch".into());
    }
    match f.dirty {
        None => return Err("git status failed".into()),
        Some(true) => return Err("uncommitted or untracked changes".into()),
        Some(false) => {}
    }
    if let Some(p) = &f.submodule_problem {
        return Err(p.clone());
    }
    if f.on_default {
        return Err(format!("on the default branch {default}"));
    }
    if let Some(n) = f.merged_pr {
        return Ok(format!("PR #{n} merged"));
    }
    if f.no_commits {
        return Err("nothing committed on it yet".into());
    }
    if f.in_default {
        return Ok(format!("merged into {default}"));
    }
    match f.other_pr {
        Some(n) => Err(format!("PR #{n} from this branch was merged, but not at this commit")),
        None => Err("not merged".into()),
    }
}

#[derive(Clone, Debug)]
pub struct Worktree {
    pub repo: PathBuf,
    pub path: PathBuf,
    pub branch: Option<String>,
    /// The commit checked out when it was looked at; removal refuses if it has moved since.
    pub head: String,
    pub verdict: Result<String, String>,
    /// Ignored files and folders (e.g. .env, node_modules) that `git worktree remove` deletes too.
    pub ignored: Vec<String>,
    /// Size on disk, measured only for merged worktrees.
    pub bytes: u64,
    /// It has checked-out submodules (checked by LintTrap, then removed with --force, which git requires).
    pub submodules: bool,
}

impl Worktree {
    /// Ignored files that are not build output: removing the worktree deletes them, so they need a yes.
    pub fn personal_ignored(&self) -> Vec<&str> {
        self.ignored.iter().filter(|p| !is_rebuilt(p)).map(String::as_str).collect()
    }

    pub fn rebuilt_count(&self) -> usize {
        self.ignored.iter().filter(|p| is_rebuilt(p)).count()
    }

    /// Merged, with nothing but build output among its ignored files: removed without asking about them.
    pub fn planned(&self) -> bool {
        self.verdict.is_ok() && self.personal_ignored().is_empty()
    }
}

/// `git status` of a worktree: (has uncommitted or untracked changes, ignored paths). None when it fails.
/// Explicit flags, so a status.showUntrackedFiles setting can't hide untracked files; no index writes.
fn status(path: &Path) -> Option<(bool, Vec<String>)> {
    let s = git(path, &["--no-optional-locks", "status", "--porcelain", "--ignored", "--untracked-files=normal"])?;
    let mut dirty = false;
    let mut ignored = Vec::new();
    for l in s.lines().filter(|l| !l.is_empty()) {
        match l.strip_prefix("!! ") {
            Some(p) => ignored.push(p.trim_matches('"').to_string()),
            None => dirty = true,
        }
    }
    Some((dirty, ignored))
}

/// Checked-out submodules of a worktree (nested ones too), as paths inside it. None when git fails.
fn submodules(wt: &Path) -> Option<Vec<String>> {
    let s = git(wt, &["submodule", "status", "--recursive"])?;
    // "<state><sha> <path> (<describe>)"; state '-' means not checked out, so nothing is on disk.
    Some(s.lines().filter(|l| !l.is_empty() && !l.starts_with('-')).filter_map(|l| l.get(1..)?.split_whitespace().nth(1).map(str::to_string)).collect())
}

/// `git worktree remove` refuses worktrees with submodules, and the worktree's own status does not show what
/// is in them. Ok((has submodules, their ignored files as paths in the worktree)) when nothing in them
/// would be lost: no changes, and no commits that are on no remote.
fn check_submodules(wt: &Path) -> Result<(bool, Vec<String>), String> {
    let subs = submodules(wt).ok_or("git submodule status failed")?;
    let mut ignored = Vec::new();
    for s in &subs {
        let dir = wt.join(s);
        let (dirty, ign) = status(&dir).ok_or_else(|| format!("git status failed in submodule {s}"))?;
        if dirty {
            return Err(format!("submodule {s} has uncommitted or untracked changes"));
        }
        let unpushed = git(&dir, &["rev-list", "-n", "1", "HEAD", "--branches", "--not", "--remotes"]).ok_or_else(|| format!("git could not read submodule {s}"))?;
        if !unpushed.trim().is_empty() {
            return Err(format!("submodule {s} has commits that are on no remote"));
        }
        ignored.extend(ign.into_iter().map(|p| format!("{s}/{p}")));
    }
    Ok((!subs.is_empty(), ignored))
}

/// Everything found under some folders.
#[derive(Default)]
pub struct Found {
    pub repos: usize,
    pub worktrees: Vec<Worktree>,
    /// (repo, note) for repos that could only partly be checked.
    pub notes: Vec<(PathBuf, String)>,
}

/// Find the repos under `folders` and check each one's worktrees. `on_repo` hears each repo as it starts.
pub fn find(folders: &[PathBuf], depth: usize, use_gh: bool, on_repo: &dyn Fn(&Path, usize, usize)) -> Found {
    let repos = find_repos(folders, depth);
    let mut found = Found { repos: repos.len(), ..Default::default() };
    for (i, repo) in repos.iter().enumerate() {
        on_repo(repo, i, repos.len());
        let rep = check_repo(repo, use_gh);
        found.notes.extend(rep.notes.into_iter().map(|n| (repo.clone(), n)));
        found.worktrees.extend(rep.worktrees);
    }
    found
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    sys::run_in(dir, "git", args).ok()
}

/// The default branch's short name and the refs that stand for it (remote first, then local).
fn default_refs(repo: &Path) -> Option<(String, Vec<String>)> {
    let mut refs = Vec::new();
    let mut name = None;
    if let Some(r) = git(repo, &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"]) {
        let r = r.trim().to_string();
        name = r.rsplit('/').next().map(str::to_string);
        refs.push(r);
    }
    let candidates: Vec<String> = match &name {
        Some(n) => vec![n.clone()],
        None => vec!["main".into(), "master".into()],
    };
    for n in candidates {
        let local = format!("refs/heads/{n}");
        if git(repo, &["rev-parse", "--verify", "--quiet", &local]).is_some() {
            refs.push(local);
            name.get_or_insert(n);
            break;
        }
    }
    name.filter(|_| !refs.is_empty()).map(|n| (n, refs))
}

/// Merged pull requests from `branch`: (number, head commit). None when gh can't answer for this repo.
fn merged_prs(repo: &Path, branch: &str) -> Option<Vec<(u64, String)>> {
    let out = sys::run_in(repo, "gh", &["pr", "list", "--head", branch, "--state", "merged", "--limit", "50", "--json", "number,headRefName,headRefOid", "--jq", r#".[] | "\(.number)\t\(.headRefName)\t\(.headRefOid)""#]).ok()?;
    Some(parse_prs(&out).remove(branch).unwrap_or_default())
}

pub fn parse_prs(text: &str) -> HashMap<String, Vec<(u64, String)>> {
    let mut m: HashMap<String, Vec<(u64, String)>> = HashMap::new();
    for line in text.lines() {
        let mut parts = line.trim().split('\t');
        if let (Some(n), Some(b), Some(oid)) = (parts.next(), parts.next(), parts.next()) {
            if let Ok(n) = n.parse() {
                m.entry(b.to_string()).or_default().push((n, oid.to_string()));
            }
        }
    }
    m
}

/// Ok when gh is installed and signed in, otherwise what the user should do about it.
pub fn gh_ready() -> Result<(), String> {
    if !sys::on_path("gh") {
        return Err("GitHub CLI (gh) is not installed. Install it with 'winget install GitHub.cli', then run 'gh auth login'.".into());
    }
    let here = std::env::temp_dir();
    sys::run_in(&here, "gh", &["auth", "status"]).map(|_| ()).map_err(|_| "GitHub CLI (gh) is not signed in. Run 'gh auth login'.".into())
}

/// Folder names whose contents a build or package manager makes again.
const REBUILT: &[&str] = &["node_modules", "dist", "build", "target", "obj", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".venv", "venv", ".tox", ".next", ".nuxt", ".turbo", ".parcel-cache", "coverage", ".gradle", "test-results"];

/// True when an ignored path is build output or a dependency folder, not something a person made.
pub fn is_rebuilt(path: &str) -> bool {
    let p = path.trim_end_matches(['/', '\\']);
    p.split(['/', '\\']).any(|c| REBUILT.iter().any(|r| r.eq_ignore_ascii_case(c) || c.ends_with(".egg-info")))
        || [".pyc", ".tsbuildinfo"].iter().any(|e| p.ends_with(e))
        || p.contains(".husky/_")
}

fn is_ancestor(repo: &Path, a: &str, b: &str) -> bool {
    git(repo, &["merge-base", "--is-ancestor", a, b]).is_some()
}

pub struct RepoReport {
    pub worktrees: Vec<Worktree>,
    /// Why the repo could not be checked, or why only part of it could.
    pub notes: Vec<String>,
}

/// Look at every worktree of the repo whose main folder is `repo`. `use_gh` asks GitHub about pull requests.
pub fn check_repo(repo: &Path, use_gh: bool) -> RepoReport {
    let mut notes = Vec::new();
    let Some(list) = git(repo, &["worktree", "list", "--porcelain"]) else {
        return RepoReport { worktrees: Vec::new(), notes: vec!["git worktree list failed".into()] };
    };
    let entries = parse_porcelain(&list);
    if entries.len() <= 1 {
        return RepoReport { worktrees: Vec::new(), notes };
    }
    let default = default_refs(repo);
    if default.is_none() {
        notes.push("no main or master branch found, so only merged pull requests count".into());
    }
    let mut gh_failed = false;
    let tips: Vec<String> = default.as_ref().map(|(_, refs)| refs.iter().filter_map(|r| git(repo, &["rev-parse", r]).map(|s| s.trim().to_string())).collect()).unwrap_or_default();
    let default_name = default.as_ref().map(|(n, _)| n.as_str()).unwrap_or("main");

    let mut worktrees = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let mut f = Facts { is_main: i == 0, bare: e.bare, detached: e.detached, locked: e.locked, prunable: e.prunable, ..Default::default() };
        let mut ignored = Vec::new();
        let mut has_subs = false;
        let plain = !(f.is_main || f.bare || f.detached || f.locked || f.prunable);
        if plain {
            if let Some((dirty, ign)) = status(&e.path) {
                f.dirty = Some(dirty);
                ignored = ign;
            }
            if f.dirty == Some(false) {
                match check_submodules(&e.path) {
                    Ok((has, ign)) => {
                        has_subs = has;
                        ignored.extend(ign);
                    }
                    Err(p) => f.submodule_problem = Some(p),
                }
            }
            if let (Some(b), Some((name, refs))) = (&e.branch, &default) {
                f.on_default = b == name;
                f.in_default = refs.iter().any(|r| is_ancestor(repo, &e.head, r));
                let reflog = git(repo, &["reflog", "show", "--format=%H", &format!("refs/heads/{b}")]).map(|s| s.lines().count());
                // Fall back to "tip is main's tip" only without a reflog: that also fits a fast-forward merge.
                f.no_commits = match reflog {
                    Some(n) if n > 0 => n == 1,
                    _ => tips.iter().any(|t| t == &e.head),
                };
            }
            // Ask GitHub only where the answer can change the verdict.
            let worth_asking = f.dirty == Some(false) && !f.on_default && !(f.in_default && !f.no_commits);
            if let (Some(b), true, false) = (&e.branch, use_gh && worth_asking, gh_failed) {
                match merged_prs(repo, b) {
                    // Only a PR that holds this exact commit counts: a reused branch name may have new work.
                    Some(v) => {
                        f.merged_pr = v.iter().find(|(_, oid)| oid == &e.head || is_ancestor(repo, &e.head, oid)).map(|(n, _)| *n);
                        f.other_pr = v.first().map(|(n, _)| *n);
                    }
                    None => {
                        gh_failed = true;
                        notes.push("gh could not list its pull requests (no GitHub remote?), so only branches merged into the default branch count".into());
                    }
                }
            }
        }
        if f.is_main {
            continue; // the repo itself is never listed
        }
        let verdict = classify(&f, default_name);
        let bytes = if verdict.is_ok() { crate::rules::measure(&e.path, None).0 } else { 0 };
        worktrees.push(Worktree { repo: repo.to_path_buf(), path: e.path.clone(), branch: e.branch.clone(), head: e.head.clone(), verdict, ignored, bytes, submodules: has_subs });
    }
    RepoReport { worktrees, notes }
}

/// Remove a merged worktree with `git worktree remove`. Checks it again first: it must still be at the same
/// commit, have no changes (in its submodules either, nor submodule commits on no remote), and have no ignored
/// files beyond those it had when it was looked at (the caller decides whether those may go).
pub fn remove(w: &Worktree, guard: &Guard) -> Result<(), String> {
    if w.verdict.is_err() {
        return Err("not merged".into());
    }
    guard.check_folder(&w.path)?;
    if strip_prefix_ci(&w.repo, &w.path).is_some() {
        return Err("it holds the repo's own folder".into());
    }
    let head = git(&w.path, &["rev-parse", "HEAD"]).ok_or("git could not read it")?;
    if head.trim() != w.head {
        return Err("a new commit was made in it since it was checked".into());
    }
    let (dirty, mut ignored) = status(&w.path).ok_or("git status failed")?;
    if dirty {
        return Err("it has uncommitted or untracked changes now".into());
    }
    let (has_subs, sub_ignored) = check_submodules(&w.path)?;
    ignored.extend(sub_ignored);
    if let Some(p) = ignored.iter().find(|p| !is_rebuilt(p) && !w.ignored.contains(p)) {
        return Err(format!("it has a new ignored file since it was checked: {p}"));
    }
    // git also refuses a worktree whose git folder has a `modules` folder, even an empty one left behind.
    // An empty one holds nothing; one with files is a submodule store, kept unless its submodules are
    // checked out (and so were checked above).
    let admin = git(&w.path, &["rev-parse", "--absolute-git-dir"]).ok_or("git could not find its git folder")?;
    let modules = PathBuf::from(admin.trim()).join("modules");
    let store = modules.is_dir() && crate::rules::measure(&modules, None).1 > 0;
    if store && !has_subs {
        return Err("its git folder holds a submodule store with no submodule checked out".into());
    }
    let path = w.path.to_string_lossy();
    // --force only gets past git's submodule refusal: everything else it would let through (changes,
    // untracked files, unpushed submodule commits) was checked just above.
    let mut args = vec!["-c", "core.longpaths=true", "worktree", "remove"];
    if has_subs || modules.is_dir() {
        args.push("--force");
    }
    args.push(&path);
    sys::run_in(&w.repo, "git", &args).map(|_| ()).map_err(|e| {
        // git deletes files first; if it fails part way the folder may be left with some of them.
        if w.path.exists() && !w.path.join(".git").exists() {
            format!("{e}. git removed it from the repo but could not delete everything; what is left is in the folder")
        } else {
            e
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_porcelain() {
        let t = "worktree C:/src/app\nHEAD aaa\nbranch refs/heads/main\n\nworktree C:/src/app-wt\nHEAD bbb\nbranch refs/heads/feature/x\nlocked reason here\n\nworktree C:/src/gone\nHEAD ccc\ndetached\nprunable gitdir file points to non-existent location\n";
        let v = parse_porcelain(t);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].path, PathBuf::from(r"C:\src\app"));
        assert_eq!(v[1].branch.as_deref(), Some("feature/x"));
        assert!(v[1].locked && !v[1].detached);
        assert!(v[2].detached && v[2].prunable && v[2].branch.is_none());
    }

    #[test]
    fn tells_build_output_from_files_people_made() {
        for p in ["node_modules/", "packages/contracts/dist/", "scripts/__pycache__/", ".husky/_/", "a/b.pyc", "packages/studio/tsconfig.tsbuildinfo", "src/x.egg-info/"] {
            assert!(is_rebuilt(p), "{p}");
        }
        for p in [".env", ".claude/settings.local.json", ".specify/feature.json", "notes/", "bin/run.sh", "out/report.pdf", ".vscode/"] {
            assert!(!is_rebuilt(p), "{p}");
        }
    }

    /// Real git in a temp folder: a worktree that changes after it was checked is kept, the rest removed.
    #[test]
    fn remove_checks_again() {
        if !sys::on_path("git") {
            return;
        }
        let base = std::env::temp_dir().join(format!("linttrap-wt-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let repo = base.join("app");
        let run = |dir: &Path, args: &[&str]| sys::run_in(dir, "git", args).unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        run(&base, &["init", "-q", "-b", "main", "app"]);
        for (k, v) in [("user.name", "t"), ("user.email", "t@t"), ("core.autocrlf", "false")] {
            run(&repo, &["config", k, v]);
        }
        fs::write(repo.join("a.txt"), "a").unwrap();
        run(&repo, &["add", "."]);
        run(&repo, &["commit", "-qm", "init"]);
        for name in ["one", "two", "three"] {
            let wt = base.join(name);
            run(&repo, &["worktree", "add", "-q", &wt.to_string_lossy(), "-b", name]);
            fs::write(wt.join(format!("{name}.txt")), name).unwrap();
            run(&wt, &["add", "."]);
            run(&wt, &["commit", "-qm", name]);
            run(&repo, &["merge", "-q", "--no-edit", name]);
        }
        let found = find(&[base.clone()], 2, false, &|_, _, _| {});
        assert_eq!(found.worktrees.len(), 3);
        assert!(found.worktrees.iter().all(|w| w.planned()), "{:?}", found.worktrees.iter().map(|w| &w.verdict).collect::<Vec<_>>());
        // After the search: a new commit in "two", an untracked file in "three".
        fs::write(base.join("two").join("more.txt"), "x").unwrap();
        run(&base.join("two"), &["add", "."]);
        run(&base.join("two"), &["commit", "-qm", "more"]);
        fs::write(base.join("three").join("new.txt"), "x").unwrap();
        let guard = Guard { cloud_roots: Vec::new(), critical: Vec::new() };
        let by = |n: &str| found.worktrees.iter().find(|w| w.path.ends_with(n)).unwrap();
        // An empty `modules` folder in the git folder (git refuses those without --force) and a path
        // longer than 260 characters (git stops part way without core.longpaths).
        let admin = run(&base.join("one"), &["rev-parse", "--absolute-git-dir"]);
        fs::create_dir_all(PathBuf::from(admin.trim()).join("modules")).unwrap();
        let mut deep = std::ffi::OsString::from(r"\\?\");
        deep.push(base.join("one").join("node_modules").join("a".repeat(120)).join("b".repeat(120)).as_os_str());
        fs::create_dir_all(&deep).unwrap();
        fs::write(PathBuf::from(&deep).join("c".repeat(40)), "x").unwrap();
        let one = by("one");
        let one = Worktree { ignored: status(&one.path).unwrap().1, ..one.clone() };
        assert_eq!(remove(&one, &guard), Ok(()));
        assert!(!base.join("one").exists());
        assert!(remove(by("two"), &guard).unwrap_err().contains("new commit"));
        assert!(remove(by("three"), &guard).unwrap_err().contains("changes"));
        assert!(base.join("two").exists() && base.join("three").exists());
        let _ = fs::remove_dir_all(&base);
    }

    /// Real git: worktrees with a submodule are removed (git needs --force for them), unless the submodule
    /// holds changes or a commit that is on no remote.
    #[test]
    fn removes_worktrees_with_submodules() {
        if !sys::on_path("git") {
            return;
        }
        let base = std::env::temp_dir().join(format!("linttrap-wt-sub-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let run = |dir: &Path, args: &[&str]| sys::run_in(dir, "git", args).unwrap_or_else(|e| panic!("git {args:?}: {e}"));
        let commit = |dir: &Path, file: &str| {
            fs::write(dir.join(file), file).unwrap();
            run(dir, &["add", "."]);
            run(dir, &["commit", "-qm", file]);
        };
        // A "remote" for the submodule, so its commits count as pushed.
        let (lib, app) = (base.join("lib"), base.join("app"));
        for r in [&lib, &app] {
            run(&base, &["init", "-q", "-b", "main", &r.to_string_lossy()]);
            for (k, v) in [("user.name", "t"), ("user.email", "t@t"), ("core.autocrlf", "false"), ("protocol.file.allow", "always")] {
                run(r, &["config", k, v]);
            }
        }
        commit(&lib, "lib.txt");
        run(&app, &["-c", "protocol.file.allow=always", "submodule", "add", "-q", &lib.to_string_lossy(), "sub"]);
        run(&app, &["commit", "-qm", "add sub"]);
        for name in ["clean", "dirty", "local"] {
            let wt = base.join(name);
            run(&app, &["worktree", "add", "-q", &wt.to_string_lossy(), "-b", name]);
            run(&wt, &["-c", "protocol.file.allow=always", "submodule", "update", "-q", "--init"]);
            for (k, v) in [("user.name", "t"), ("user.email", "t@t")] {
                run(&wt.join("sub"), &["config", k, v]);
            }
            commit(&wt, &format!("{name}.txt"));
            run(&app, &["merge", "-q", "--no-edit", name]);
        }
        fs::write(base.join("dirty").join("sub").join("scratch.txt"), "x").unwrap();
        commit(&base.join("local").join("sub"), "unpushed.txt");
        run(&base.join("local"), &["add", "sub"]);
        run(&base.join("local"), &["commit", "-qm", "bump sub"]);
        run(&app, &["merge", "-q", "--no-edit", "local"]);

        let found = find(&[base.clone()], 2, false, &|_, _, _| {});
        let by = |n: &str| found.worktrees.iter().find(|w| w.path.ends_with(n)).unwrap();
        assert!(by("clean").planned() && by("clean").submodules, "{:?}", by("clean").verdict);
        assert!(by("dirty").verdict.as_ref().unwrap_err().contains("changes"), "{:?}", by("dirty").verdict);
        assert!(by("local").verdict.as_ref().unwrap_err().contains("no remote"), "{:?}", by("local").verdict);
        let guard = Guard { cloud_roots: Vec::new(), critical: Vec::new() };
        assert_eq!(remove(by("clean"), &guard), Ok(()));
        assert!(!base.join("clean").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_prs() {
        let m = parse_prs("12\tfeature/x\tabc\n13\tfeature/x\tdef\nbad line\n");
        assert_eq!(m["feature/x"], vec![(12, "abc".to_string()), (13, "def".to_string())]);
    }

    fn clean() -> Facts {
        Facts { dirty: Some(false), ..Default::default() }
    }

    #[test]
    fn merged_locally_or_by_pr() {
        assert!(classify(&Facts { in_default: true, ..clean() }, "main").is_ok());
        assert_eq!(classify(&Facts { merged_pr: Some(7), ..clean() }, "main"), Ok("PR #7 merged".into()));
        // A merged PR settles a branch whose tip is also main's tip.
        assert!(classify(&Facts { merged_pr: Some(7), in_default: true, no_commits: true, ..clean() }, "main").is_ok());
    }

    #[test]
    fn keeps_unsure_cases() {
        assert!(classify(&clean(), "main").is_err());
        assert!(classify(&Facts { other_pr: Some(3), ..clean() }, "main").is_err());
        assert!(classify(&Facts { in_default: true, no_commits: true, ..clean() }, "main").is_err());
        assert!(classify(&Facts { in_default: true, dirty: Some(true), ..Default::default() }, "main").is_err());
        assert!(classify(&Facts { in_default: true, ..Default::default() }, "main").is_err()); // status failed
        for f in [Facts { is_main: true, ..clean() }, Facts { locked: true, ..clean() }, Facts { detached: true, ..clean() }, Facts { bare: true, ..clean() }, Facts { prunable: true, ..clean() }, Facts { on_default: true, ..clean() }] {
            assert!(classify(&Facts { in_default: true, merged_pr: Some(1), ..f }, "main").is_err());
        }
    }
}
