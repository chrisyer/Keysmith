#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const rawVersion = process.argv[2]?.trim();
if (!rawVersion || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(rawVersion)) {
  console.error('Usage: node scripts/sync-version.mjs <semver> (e.g. 0.1.7)');
  process.exit(1);
}
const version = rawVersion;
const root = process.cwd();
const tauriConfPath = path.join(root, 'apps/desktop/src-tauri/tauri.conf.json');
const oldVersion = JSON.parse(fs.readFileSync(tauriConfPath, 'utf8')).version;

function replaceJsonVersion(relPath) {
  const full = path.join(root, relPath);
  const data = JSON.parse(fs.readFileSync(full, 'utf8'));
  data.version = version;
  fs.writeFileSync(full, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
  console.log(`Updated ${relPath} -> ${version}`);
}

function replaceCargoPackageVersion(relPath) {
  const full = path.join(root, relPath);
  const text = fs.readFileSync(full, 'utf8');
  const next = text.replace(
    /(^\[package\][\s\S]*?^version\s*=\s*")[^"]+(")/m,
    `$1${version}$2`,
  );
  if (next === text) {
    throw new Error(`Could not locate [package] version in ${relPath}`);
  }
  fs.writeFileSync(full, next, 'utf8');
  console.log(`Updated ${relPath} -> ${version}`);
}

function replaceAllSemverOccurrences(relPath, filterFn) {
  const full = path.join(root, relPath);
  if (!fs.existsSync(full) || !oldVersion || oldVersion === version) return;
  const text = fs.readFileSync(full, 'utf8');
  const next = filterFn ? filterFn(text) : text.replaceAll(oldVersion, version);
  if (next !== text) {
    fs.writeFileSync(full, next, 'utf8');
    console.log(`Updated ${relPath} (${oldVersion} -> ${version})`);
  }
}

replaceJsonVersion('apps/desktop/src-tauri/tauri.conf.json');
replaceJsonVersion('apps/desktop/package.json');
replaceJsonVersion('apps/browser-extension/manifest.json');
replaceJsonVersion('apps/browser-extension/manifest.firefox.json');
replaceCargoPackageVersion('crates/keysmith-core/Cargo.toml');
replaceCargoPackageVersion('crates/keysmith-cli/Cargo.toml');
replaceCargoPackageVersion('apps/desktop/src-tauri/Cargo.toml');

const lockPath = path.join(root, 'package-lock.json');
if (fs.existsSync(lockPath)) {
  const lockText = fs.readFileSync(lockPath, 'utf8');
  const nextLock = lockText.replace(
    /("apps\/desktop":\s*\{[^}]*"version":\s*")[^"]+(")/m,
    `$1${version}$2`,
  );
  if (nextLock !== lockText) {
    fs.writeFileSync(lockPath, nextLock, 'utf8');
    console.log(`Updated package-lock.json (apps/desktop -> ${version})`);
  }
}

replaceAllSemverOccurrences('README.md', (text) =>
  text.replaceAll(
    `raw.githubusercontent.com/chrisyer/Keysmith/v${oldVersion}/install.sh`,
    `raw.githubusercontent.com/chrisyer/Keysmith/v${version}/install.sh`,
  ),
);
replaceAllSemverOccurrences('website/app.js');
replaceAllSemverOccurrences('website/index.html');

const aboutPath = 'apps/desktop/src/features/modals/AboutModal.tsx';
const aboutFull = path.join(root, aboutPath);
if (fs.existsSync(aboutFull)) {
  const aboutText = fs.readFileSync(aboutFull, 'utf8');
  const updatedAbout = aboutText.replace(
    /('v)\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?('|"|`)/,
    `$1${version}$3`,
  );
  if (updatedAbout !== aboutText) {
    fs.writeFileSync(aboutFull, updatedAbout, 'utf8');
    console.log(`Updated ${aboutPath} -> v${version}`);
  }
}
