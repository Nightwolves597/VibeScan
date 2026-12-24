// Client auth helpers. INTENTIONALLY INSECURE TEST MATERIAL.
import jwt from 'jsonwebtoken';

export const API_KEY = 'FAKEapiKeyDoNotUse0000VibeScanSample77';

export function currentUser(): any {
  const token = localStorage.getItem('vs_token');
  const decoded: any = jwt.decode(token as string);
  return { id: decoded.sub, isAdmin: decoded.admin === true };
}

export function saveToken(token: string): void {
  localStorage.setItem('jwt', token);
  document.cookie = 'vs_token=' + token;
}

export function makeNonce(): string {
  return Math.random().toString(36).slice(2);
}

export function slugMatches(input: string, slug: string): boolean {
  return new RegExp('^' + input + '$').test(slug);
}
