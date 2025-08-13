/**
 * A script to gather system security and configuration details for Windows, macOS, and Linux.
 * It checks for disk encryption, OS updates, antivirus software, and sleep timeout settings.
 */

import { exec } from 'child_process';
import os from 'os';

function runCommand(cmd) {
    return new Promise((resolve, reject) => {
        exec(cmd, (err, stdout) => {
            if (err) return reject(err);
            resolve(stdout.trim());
        });
    });
}

async function getDiskEncryption() {
    if (os.platform() === 'win32') {
        // For Windows, use the manage-bde utility to check BitLocker status.
        const out = await runCommand('manage-bde -status');
        return out.includes('Percentage Encrypted: 100%');
    } else if (os.platform() === 'darwin') {
        // For macOS, use fdesetup to check FileVault status.
        const out = await runCommand('fdesetup status');
        return out.toLowerCase().includes('filevault is on');
    } else {
        // For Linux, check for 'crypt' in lsblk output, a common indicator of LUKS encryption.
        const out = await runCommand('lsblk');
        return out.includes('crypt');
    }
}

async function getLinuxUpdateStatus() {
    const osRelease = await runCommand('cat /etc/os-release');
    let checkCmd = '';

    // Select the appropriate package manager command based on the distro ID.
    if (osRelease.includes('ID=ubuntu') || osRelease.includes('ID=debian')) {
        // Suppress stderr and filter out the "Listing..." header from apt's output.
        checkCmd = 'apt list --upgradeable 2>/dev/null | grep -v "Listing..."';
    } else if (osRelease.includes('ID=fedora') || osRelease.includes('ID="centos"') || osRelease.includes('ID="rhel"')) {
        checkCmd = 'dnf check-update -q';
    } else if (osRelease.includes('ID=arch')) {
        checkCmd = 'pacman -Qu';
    } else if (osRelease.includes('ID=sles') || osRelease.includes('ID=opensuse')) {
        checkCmd = 'zypper lu';
    } else if (osRelease.includes('ID=alpine')) {
        checkCmd = 'apk version -l "<"';
    } else {
        throw new Error('Unsupported Linux distro for update check');
    }

    const out = await runCommand(checkCmd);

    // If the command output has content, it means there are packages to update.
    return out.trim().length > 0 ? 'updateAvailable' : 'latest';
}

async function getOSUpdateStatus() {
    if (os.platform() === 'win32') {
        // This PowerShell command checks for Windows Updates.
        // It also ensures the necessary 'PSWindowsUpdate' module is installed first.
        const psCommand = `
            if (-not (Get-Module -ListAvailable -Name PSWindowsUpdate)) {
                Install-Module -Name PSWindowsUpdate -Force -AcceptLicense -Scope CurrentUser
            }
            Get-WindowsUpdate
        `;
        const out = await runCommand(psCommand);
        return out.length > 0 ? 'updateAvailable' : 'latest';

    } else if (os.platform() === 'darwin') {
        const out = await runCommand('softwareupdate -l');
        // On macOS, 'softwareupdate -l' lists pending updates. A '*' indicates an available update.
        const available = out.includes('* Label:');
        return available ? 'updateAvailable' : 'latest';
    } else {
        // For Linux, delegate to the specialized distribution-aware function.
        return await getLinuxUpdateStatus();
    }
}

async function getAntivirusStatus() {
    if (os.platform() === 'win32') {
        // Query Windows Security Center for registered antivirus products.
        const out = await runCommand('powershell -Command "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct"');
        return out.length > 0;

    } else if (os.platform() === 'darwin') {
        // Check for common AV application names in the /Applications folder and in running processes.
        const avApps = [
            'Norton', 'McAfee', 'Avast', 'AVG', 'Bitdefender', 'Kaspersky',
            'Sophos', 'ESET', 'Intego', 'TrendMicro'
        ];
        const out = await runCommand('ls /Applications 2>/dev/null && ps -A');
        return avApps.some(app => out.toLowerCase().includes(app.toLowerCase()));

    } else {
        // Check for common AV services/processes using systemctl (if available) or ps as a fallback.
        const output = await runCommand(
            'systemctl list-units --type=service --all 2>/dev/null || ps -A'
        );
        return /(clam|freshclam|sav-protect|sav-rms|avgd|avgam|avgupdate|avast|mcafee|isec|f-prot|bitdefender|eset)/i.test(output);
    }
}

async function getSleepTimeout() {
    if (os.platform() === 'win32') {
        const out = await runCommand('powercfg /query');

        // Regex to find and capture the hexadecimal values for AC and DC sleep timeouts.
        const sleepRegex = /Sleep after.*?Current AC Power Setting Index:.*?0x([0-9a-fA-F]+).*?Current DC Power Setting Index:.*?0x([0-9a-fA-F]+)/s;

        const match = out.match(sleepRegex);
        const acHex = match?.[1] || '0'; // Default to '0' if not found
        const dcHex = match?.[2] || '0';

        // Windows stores these values in seconds. Convert to minutes.
        const pluggedInMinutes = parseInt(acHex, 16) / 60;
        const onBatteryMinutes = parseInt(dcHex, 16) / 60;

        return {
            pluggedIn: pluggedInMinutes,
            onBattery: onBatteryMinutes
        };
    } else if (os.platform() === 'darwin') {
        // On macOS, use pmset to get power management settings and parse the sleep value.
        const out = await runCommand('pmset -g custom');
        const match = out.match(/ sleep\s+(\d+)/);
        return match ? parseInt(match[1], 10) : null;

    } else {
        // On Linux, attempt multiple methods to find the sleep timeout as it varies by desktop environment.
        try {
            // 1. Try GSettings for GNOME-based environments. Value is in seconds.
            let stdout = await runCommand('gsettings get org.gnome.settings-daemon.plugins.power sleep-inactive-ac-timeout 2>/dev/null');
            if (stdout.trim()) {
                return parseInt(stdout, 10) / 60;
            }

            // 2. Fallback to upower. Value is in seconds.
            let output = await runCommand('upower -d 2>/dev/null | grep -i "sleep"');
            const upowerMatch = output.match(/sleep\s*:\s*(\d+)/i);
            if (upowerMatch) {
                return parseInt(upowerMatch[1], 10) / 60;
            }

            // 3. Fallback to loginctl for idle hint. Value is in microseconds.
            stdout = await runCommand('loginctl show-session $(loginctl | awk \'NR==2{print $1}\') -p IdleHint -p IdleSinceHint');
            const idleMatch = stdout.match(/IdleHintSec=(\d+)/); // Check for IdleHintSec
            if (idleMatch) {
                return parseInt(idleMatch[1], 10) / 60;
            }
        } catch {
            // If all methods fail, return null.
            return null;
        }
    }
}

(async () => {
    const results = {
        diskEncryption: await getDiskEncryption(),
        osUpdateAvailable: await getOSUpdateStatus(),
        antivirusInstalled: await getAntivirusStatus(),
        sleepTimeoutMinutes: await getSleepTimeout()
    };
    console.log(JSON.stringify(results, null, 2));
})();