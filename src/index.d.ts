export type Algorithm = 'scrypt' | 'pbkdf2' | 'argon2';
export type DetectedAlgorithm =
  | 'armorpass' | 'bcrypt' | 'argon2' | 'pbkdf2' | 'unknown';

export interface ScryptParams { N?: number; r?: number; p?: number; keylen?: number; }
export interface Pbkdf2Params { iterations?: number; digest?: string; keylen?: number; }
export interface Argon2Params { memoryCost?: number; timeCost?: number; parallelism?: number; keylen?: number; }

export interface HashOptions {
  algorithm?: Algorithm;
  params?: ScryptParams | Pbkdf2Params | Argon2Params;
  pepper?: string | Buffer;
  saltLength?: number;
}

export interface VerifyOptions { pepper?: string | Buffer; }

export interface StrengthResult {
  score: 0 | 1 | 2 | 3 | 4;
  feedback: string[];
  entropyBits: number;
}

export interface MigrateResult {
  migrated: boolean;
  hash: string;
  algorithm: DetectedAlgorithm;
  reason: 'already-current' | 'password-mismatch' | 'verify-error' | 'rehashed';
  error?: string;
}

export function hash(password: string, options?: HashOptions): Promise<string>;
export function hashSync(password: string, options?: HashOptions): string;
export function verify(password: string, storedHash: string, options?: VerifyOptions): Promise<boolean>;
export function verifySync(password: string, storedHash: string, options?: VerifyOptions): boolean;
export function needsRehash(storedHash: string, options?: HashOptions): boolean;

export function checkStrength(password: string): StrengthResult;
export function isBreached(password: string, options?: { timeout?: number }): Promise<boolean>;

export function generateToken(bytes?: number, encoding?: BufferEncoding): string;
export function generateApiKey(options?: { prefix?: string; environment?: string; bytes?: number }): string;
export function encrypt(plaintext: string, key: string | Buffer): string;
export function decrypt(ciphertext: string, key: string | Buffer): string;

export function isArmorPassHash(str: string): boolean;
export const DEFAULT_ALGORITHM: Algorithm;
export const ALGORITHMS: Record<Algorithm, unknown>;

export function detectAlgorithm(hash: string): DetectedAlgorithm;
export function verifyAuto(password: string, hash: string, options?: VerifyOptions): Promise<boolean>;
export function migrate(password: string, oldHash: string, options?: HashOptions): Promise<MigrateResult>;
export function isBcryptAvailable(): boolean;
export function isArgon2Available(): boolean;