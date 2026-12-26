// What to type to install a command that the server does not have, for that server's package manager.

export type PM = "apt" | "dnf" | "yum" | "pacman" | "apk" | "zypper";

/** Package names that differ from the command name (or between distributions). A plain string = same on every distribution. */
const PKG: Record<string, string | Partial<Record<PM, string>>> = {
  tree: "tree", htop: "htop", curl: "curl", wget: "wget", git: "git", vim: "vim", nano: "nano", rsync: "rsync",
  tmux: "tmux", screen: "screen", jq: "jq", unzip: "unzip", zip: "zip", lsof: "lsof", strace: "strace", ncdu: "ncdu",
  iotop: "iotop", nmap: "nmap", tcpdump: "tcpdump", traceroute: "traceroute", bc: "bc", less: "less",
  telnet: { apt: "telnet", dnf: "telnet", yum: "telnet", pacman: "inetutils", apk: "busybox-extras", zypper: "telnet" },
  file: "file", make: "make", python3: "python3", sudo: "sudo", bzip2: "bzip2", ethtool: "ethtool", iftop: "iftop",
  nload: "nload", lynx: "lynx", rg: "ripgrep", fzf: "fzf", ufw: "ufw", iptables: "iptables",
  emacs: { apt: "emacs", dnf: "emacs", yum: "emacs", pacman: "emacs", apk: "emacs-nox", zypper: "emacs" },
  dig: { apt: "dnsutils", dnf: "bind-utils", yum: "bind-utils", pacman: "bind", apk: "bind-tools", zypper: "bind-utils" },
  nslookup: { apt: "dnsutils", dnf: "bind-utils", yum: "bind-utils", pacman: "bind", apk: "bind-tools", zypper: "bind-utils" },
  host: { apt: "bind9-host", dnf: "bind-utils", yum: "bind-utils", pacman: "bind", apk: "bind-tools", zypper: "bind-utils" },
  ifconfig: "net-tools", netstat: "net-tools", route: "net-tools", arp: "net-tools",
  ping: { apt: "iputils-ping", dnf: "iputils", yum: "iputils", pacman: "iputils", apk: "iputils", zypper: "iputils" },
  nc: { apt: "netcat-openbsd", dnf: "nmap-ncat", yum: "nmap-ncat", pacman: "openbsd-netcat", apk: "netcat-openbsd", zypper: "netcat-openbsd" },
  ip: { apt: "iproute2", dnf: "iproute", yum: "iproute", pacman: "iproute2", apk: "iproute2", zypper: "iproute2" },
  ss: { apt: "iproute2", dnf: "iproute", yum: "iproute", pacman: "iproute2", apk: "iproute2", zypper: "iproute2" },
  iostat: "sysstat", mpstat: "sysstat", sar: "sysstat", pidstat: "sysstat",
  watch: { apt: "procps", dnf: "procps-ng", yum: "procps-ng", pacman: "procps-ng", apk: "procps", zypper: "procps" },
  pgrep: { apt: "procps", dnf: "procps-ng", yum: "procps-ng", pacman: "procps-ng", apk: "procps", zypper: "procps" },
  pkill: { apt: "procps", dnf: "procps-ng", yum: "procps-ng", pacman: "procps-ng", apk: "procps", zypper: "procps" },
  free: { apt: "procps", dnf: "procps-ng", yum: "procps-ng", pacman: "procps-ng", apk: "procps", zypper: "procps" },
  locate: { apt: "plocate", dnf: "plocate", yum: "mlocate", pacman: "plocate", apk: "mlocate", zypper: "mlocate" },
  xz: { apt: "xz-utils", dnf: "xz", yum: "xz", pacman: "xz", apk: "xz", zypper: "xz" },
  "7z": { apt: "p7zip-full", dnf: "p7zip", yum: "p7zip", pacman: "p7zip", apk: "p7zip", zypper: "p7zip" },
  gcc: "gcc",
  "g++": { apt: "g++", dnf: "gcc-c++", yum: "gcc-c++", pacman: "gcc", apk: "g++", zypper: "gcc-c++" },
  ssh: { apt: "openssh-client", dnf: "openssh-clients", yum: "openssh-clients", pacman: "openssh", apk: "openssh-client", zypper: "openssh" },
  scp: { apt: "openssh-client", dnf: "openssh-clients", yum: "openssh-clients", pacman: "openssh", apk: "openssh-client", zypper: "openssh" },
  sftp: { apt: "openssh-client", dnf: "openssh-clients", yum: "openssh-clients", pacman: "openssh", apk: "openssh-client", zypper: "openssh" },
  crontab: { apt: "cron", dnf: "cronie", yum: "cronie", pacman: "cronie", apk: "dcron", zypper: "cron" },
  sqlite3: { apt: "sqlite3", dnf: "sqlite", yum: "sqlite", pacman: "sqlite", apk: "sqlite", zypper: "sqlite3" },
  "pip3": { apt: "python3-pip", dnf: "python3-pip", yum: "python3-pip", pacman: "python-pip", apk: "py3-pip", zypper: "python3-pip" },
  node: { apt: "nodejs", dnf: "nodejs", yum: "nodejs", pacman: "nodejs", apk: "nodejs", zypper: "nodejs" },
  npm: "npm",
  btop: "btop", nethogs: "nethogs", pv: "pv", mc: "mc", dos2unix: "dos2unix", iperf3: "iperf3",
  pstree: { apt: "psmisc", dnf: "psmisc", yum: "psmisc", pacman: "psmisc", apk: "psmisc", zypper: "psmisc" },
  awk: "gawk",
  "fail2ban-client": "fail2ban",
  auditctl: { apt: "auditd", dnf: "audit", yum: "audit", pacman: "audit", apk: "audit", zypper: "audit" },
  glances: "glances", smartctl: "smartmontools", lnav: "lnav", whois: "whois", socat: "socat", vnstat: "vnstat", zstd: "zstd",
  autossh: "autossh", lynis: "lynis", openssl: "openssl", certbot: "certbot", chronyc: "chrony", logrotate: "logrotate", "firewall-cmd": "firewalld",
  fuser: { apt: "psmisc", dnf: "psmisc", yum: "psmisc", pacman: "psmisc", apk: "psmisc", zypper: "psmisc" },
  sensors: { apt: "lm-sensors", dnf: "lm_sensors", yum: "lm_sensors", pacman: "lm_sensors", apk: "lm-sensors", zypper: "sensors" },
  sshfs: { apt: "sshfs", dnf: "fuse-sshfs", yum: "fuse-sshfs", pacman: "sshfs", apk: "sshfs", zypper: "sshfs" },
  setfacl: "acl",
  gpg: { apt: "gnupg", dnf: "gnupg2", yum: "gnupg2", pacman: "gnupg", apk: "gnupg", zypper: "gpg2" },
  needrestart: "needrestart",
  "unattended-upgrade": { apt: "unattended-upgrades" },
  psql: { apt: "postgresql-client", dnf: "postgresql", yum: "postgresql", pacman: "postgresql", apk: "postgresql-client", zypper: "postgresql" },
  mysql: { apt: "mariadb-client", dnf: "mariadb", yum: "mariadb", pacman: "mariadb-clients", apk: "mariadb-client", zypper: "mariadb-client" },
  "redis-cli": { apt: "redis-tools", dnf: "redis", yum: "redis", pacman: "redis", apk: "redis", zypper: "redis" },
  mtr: { apt: "mtr-tiny", dnf: "mtr", yum: "mtr", pacman: "mtr", apk: "mtr", zypper: "mtr" },
};

/** Commands that differ between distributions: also checked, so that the helper can point at what this server uses. */
const PLATFORM = ["systemctl", "journalctl", "rc-service", "rc-update", "service", "apt", "apt-get", "dpkg", "dnf", "yum", "rpm", "apk", "pacman", "zypper", "firewall-cmd", "doas"];

/** The commands worth checking on a server. */
export const PROBE_NAMES: string[] = [...new Set([...Object.keys(PKG), ...PLATFORM])];

/** The Red Hat family and its major version (Fedora is not one of them: it carries these tools itself). */
function redHat(os: string | null): { rhel: boolean; major: number } | null {
  const m = os && /^(Red Hat Enterprise Linux|CentOS|Rocky Linux|AlmaLinux|Oracle Linux)\D*(\d+)/.exec(os);
  return m ? { rhel: m[1] === "Red Hat Enterprise Linux" || m[1] === "Oracle Linux", major: Number(m[2]) } : null;
}

/** What the Red Hat family only has in the extra EPEL repository (checked on 7, 8, 9 and 10). */
const EPEL = ["htop", "ncdu", "iftop", "nload", "rg", "fzf", "ufw", "7z", "btop", "nethogs", "pv", "fail2ban-client", "glances", "lnav", "vnstat", "autossh", "lynis", "certbot", "sshfs", "needrestart"];
/** Also from EPEL, but only on these versions. */
const EPEL_ON: Record<string, (major: number) => boolean> = {
  screen: (v) => v >= 8, jq: (v) => v === 7, node: (v) => v === 7, npm: (v) => v === 7, zstd: (v) => v === 7, "redis-cli": (v) => v === 7,
};

/** What turns EPEL on there, when `cmd` can only be installed from it; null when the ordinary repositories have it. */
export function repoFor(cmd: string, pm: string | null, os: string | null): string | null {
  const r = redHat(os);
  if (!r || (pm !== "dnf" && pm !== "yum") || !(EPEL.includes(cmd) || EPEL_ON[cmd]?.(r.major))) return null;
  // CentOS, Rocky and Alma ship the package that adds it; Red Hat itself has to be given its address
  if (!r.rhel) return `${pm} install epel-release`;
  const url = r.major === 7 ? "https://archives.fedoraproject.org/pub/archive/epel/7/x86_64/Packages/e/epel-release-7-14.noarch.rpm"
    : `https://dl.fedoraproject.org/pub/epel/epel-release-latest-${r.major}.noarch.rpm`;
  return `${pm} install ${url}`;
}

/** Tools a distribution does not package at all, or only in a repository we do not turn on (checked by installing there). */
export function unavailable(cmd: string, pm: string | null, os: string | null): boolean {
  const r = redHat(os);
  if (cmd === "unattended-upgrade") return !!pm && pm !== "apt";
  if (cmd === "needrestart") return pm === "pacman" || pm === "apk";
  if (cmd === "lynis") return pm === "apk";
  if (r && ((r.major === 7 && ["rg", "fzf", "btop"].includes(cmd)) || (r.major === 8 && ["lynx", "sshfs"].includes(cmd)) || (r.major === 10 && ["autossh", "redis-cli"].includes(cmd)))) return true;
  if (!os) return false;
  return (cmd === "btop" && /^(Debian GNU\/Linux (9|10)\b|Ubuntu 18\.)/.test(os)) || ((cmd === "rg" || cmd === "fzf") && /^Ubuntu 18\./.test(os));
}

/** Names that changed between versions of one distribution. */
function packageOn(cmd: string, os: string): string | null {
  const r = redHat(os);
  if (cmd === "locate" && ((r && r.major <= 9) || /^(Debian GNU\/Linux (9|10)\b|Ubuntu (18|20)\.)/.test(os))) return "mlocate";
  if (cmd === "7z" && r) return "p7zip-plugins"; // `p7zip` alone only brings `7za`
  return null;
}

/** The package that provides `cmd`; `guess` = it is not in the table, so the command name is assumed. */
export function packageFor(cmd: string, pm: string | null, os: string | null = null): { name: string; guess: boolean } {
  const own = pm && os ? packageOn(cmd, os) : null;
  if (own) return { name: own, guess: false };
  const e = PKG[cmd];
  if (e === undefined) return { name: cmd, guess: true };
  if (typeof e === "string") return { name: e, guess: false };
  return { name: (pm && e[pm as PM]) || cmd, guess: !(pm && e[pm as PM]) };
}

const VERB: Record<PM, string> = { apt: "apt install", dnf: "dnf install", yum: "yum install", pacman: "pacman -S", apk: "apk add", zypper: "zypper install" };

/** The word that runs a command as administrator there: `doas` where there is no `sudo` (Alpine). */
export function suWord(tools: ToolsInfo | null): string {
  return tools && tools.missing.has("sudo") && !tools.missing.has("doas") ? "doas" : "sudo";
}

/** The install command for `cmd` (`repo`: what to run first to reach the package), or null when the package manager is unknown or the distribution does not have it. */
export function installCommand(cmd: string, pm: string | null, root: boolean, su = "sudo", os: string | null = null): { text: string; guess: boolean; repo: string | null } | null {
  if (!pm || !(pm in VERB) || unavailable(cmd, pm, os)) return null;
  const { name, guess } = packageFor(cmd, pm, os);
  const as = root ? "" : `${su} `;
  const repo = repoFor(cmd, pm, os);
  return { text: `${as}${VERB[pm as PM]} ${name}`, guess, repo: repo ? as + repo : null };
}

/**
 * What this server uses where it lacks `cmd` (another distribution's way of doing the same): the command to name and
 * what to type. Null when the server has `cmd`, or there is nothing to point at.
 */
export function insteadOf(cmd: string, tools: ToolsInfo | null): { cmd: string; text: string } | null {
  if (!tools || !tools.missing.has(cmd)) return null;
  const has = (c: string) => !tools.missing.has(c);
  const su = tools.root ? "" : `${suWord(tools)} `;
  const pm = tools.pm && tools.pm in VERB ? (tools.pm as PM) : null;
  const way = (c: string, text: string) => ({ cmd: c, text });
  /** The list of installed packages, the way of that package manager. */
  const listed = (): { cmd: string; text: string } | null =>
    pm === "apt" ? way("dpkg", "dpkg -l ") : pm === "apk" ? way("apk", "apk info ") : pm === "pacman" ? way("pacman", "pacman -Q ") : pm ? way("rpm", "rpm -qa ") : null;
  switch (cmd) {
    case "systemctl": return has("rc-service") ? way("rc-service", `${su}rc-service `) : has("service") ? way("service", `${su}service `) : null;
    case "journalctl": return way("tail", `${su}tail -n 100 /var/log/${pm === "apt" ? "syslog" : "messages"} `);
    case "rc-service": return has("systemctl") ? way("systemctl", `${su}systemctl status `) : null;
    case "rc-update": return has("systemctl") ? way("systemctl", `${su}systemctl enable `) : null;
    case "service": return has("systemctl") ? way("systemctl", `${su}systemctl status `) : null;
    case "apt": case "apt-get": case "dnf": case "yum": case "apk": case "pacman": case "zypper": {
      const own = cmd === "apt-get" ? "apt" : cmd;
      return pm && pm !== own ? way(pm, `${su}${VERB[pm]} `) : null;
    }
    case "dpkg": case "rpm": {
      const l = listed();
      return l && l.cmd !== cmd ? l : null;
    }
    case "ufw": return has("firewall-cmd") ? way("firewall-cmd", `${su}firewall-cmd --list-all `) : null;
    case "firewall-cmd": return has("ufw") ? way("ufw", `${su}ufw status `) : null;
    // Alpine has no `ss` of its own; its `netstat` answers the same question
    case "ss": return has("netstat") ? way("netstat", `${su}netstat -tulnp `) : null;
    case "netstat": return has("ss") ? way("ss", `${su}ss -tulnp `) : null;
    case "sudo": return has("doas") ? way("doas", "doas ") : null;
    case "doas": return has("sudo") ? way("sudo", "sudo ") : null;
    default: return null;
  }
}

/** "bash: tree: command not found" and its relatives (bash/zsh/dash, English/Korean, Ubuntu's hint). */
const NOT_FOUND: RegExp[] = [
  /(?:^|\s)([A-Za-z0-9._+-]+): (?:command not found|명령어를 찾을 수 없음|명령을 찾을 수 없습니다|not found)\s*$/,
  /command not found: ([A-Za-z0-9._+-]+)\s*$/,
  /Command '([A-Za-z0-9._+-]+)' not found/,
];

export function notFoundCommand(line: string): string | null {
  for (const re of NOT_FOUND) {
    const m = re.exec(line);
    if (m) return m[1];
  }
  return null;
}

export interface ToolsInfo {
  pm: string | null;
  root: boolean;
  os: string | null;
  missing: Set<string>;
  /** Programs in /usr/sbin & co.: installed, but not on an ordinary user's PATH. */
  sbin: Set<string>;
}
