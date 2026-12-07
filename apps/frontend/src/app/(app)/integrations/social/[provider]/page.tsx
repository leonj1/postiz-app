import { ContinueIntegration } from '@gitroom/frontend/components/launches/continue.integration';
import { cookies } from 'next/headers';
import { readBrowserSession } from '@gitroom/helpers/auth/browser.session';

export const dynamic = 'force-dynamic';

export default async function Page(props: {
  params: Promise<{
    provider: string;
  }>;
  searchParams: Promise<any>;
}) {
  const searchParams = await props.searchParams;
  const params = await props.params;

  const { provider } = params;

  const session = readBrowserSession((await cookies()).get('auth')?.value);
  return (
    <ContinueIntegration
      searchParams={searchParams}
      provider={provider}
      logged={!!session}
    />
  );
}
