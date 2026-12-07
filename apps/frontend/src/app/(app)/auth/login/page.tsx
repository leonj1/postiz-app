import { getT } from '@gitroom/react/translation/get.translation.service.backend';

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const [t, query] = await Promise.all([getT(), searchParams]);
  const signIn = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (
      typeof value === 'string' &&
      !['error', 'code', 'state', 'org', 'loggedAuth'].includes(key)
    ) {
      signIn.set(key, value);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-4">
      <h1 className="text-3xl font-bold">{t('sign_in', 'Sign in')}</h1>
      {query.error === 'sign-in' && (
        <p role="alert" className="text-red-300">
          {t(
            'identity_provider_sign_in_failed',
            'Sign-in could not be completed. Please try again.'
          )}
        </p>
      )}
      <a
        href={`/auth/identity-provider/login?${signIn.toString()}`}
        className="rounded-lg border border-white/20 bg-white/10 px-4 py-3 text-center font-medium hover:bg-white/20"
      >
        {t(
          'sign_in_with_identity_provider',
          'Continue with identity-provider-rs'
        )}
      </a>
    </div>
  );
}
