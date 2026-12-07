import { parse } from 'tldts';

export function getCookieUrlFromDomain(domain: string) {
  const url = parse(domain);
  return url.domain! ? '.' + url.domain! : url.hostname!;
}

export function getBrowserCookieDomain() {
  if (process.env.NOT_SECURED) {
    return undefined;
  }

  const options = { allowPrivateDomains: true };
  const frontend = parse(process.env.FRONTEND_URL || '', options);
  const backend = parse(process.env.NEXT_PUBLIC_BACKEND_URL || '', options);
  if (
    frontend.domain &&
    frontend.domain === backend.domain &&
    frontend.hostname !== backend.hostname
  ) {
    return '.' + frontend.domain;
  }
  return undefined;
}
