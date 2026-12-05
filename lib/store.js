import fs from 'node:fs';
import path from 'node:path';
import { seal, open } from './crypto.js';

/**
 * قاعدة بيانات ملف واحد مشفرة بالكامل (AES-256-GCM).
 * الكتابة ذرية (ملف مؤقت ثم إعادة تسمية) وبصلاحيات 0600.
 */
export class EncryptedStore {
  constructor(file, key) {
    this.file = file;
    this.key = key;
    this.queue = Promise.resolve();
    this.data = { users: {}, emails: {}, items: {}, sources: {}, usage: {} };
    if (fs.existsSync(file)) {
      const raw = fs.readFileSync(file, 'utf8');
      this.data = { ...this.data, ...JSON.parse(open(this.key, raw, 'rashfa-db')) };
    }
  }

  /** تنفيذ تعديل متسلسل ثم حفظه مشفراً */
  mutate(fn) {
    const run = this.queue.then(async () => {
      const result = await fn(this.data);
      const tmp = this.file + '.tmp';
      fs.writeFileSync(tmp, seal(this.key, JSON.stringify(this.data), 'rashfa-db'), { mode: 0o600 });
      fs.renameSync(tmp, this.file);
      return result;
    });
    this.queue = run.catch(() => {});
    return run;
  }
}

export function openStore(dataDir, key) {
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  return new EncryptedStore(path.join(dataDir, 'rashfa.db.enc'), key);
}
