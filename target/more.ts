const cp = require('child_process');
import fs from 'fs';

export function run(cmd: string, file: string, pattern: string) {
  cp.exec(cmd);
  fs.readFileSync(file);
  return new RegExp(pattern);
}