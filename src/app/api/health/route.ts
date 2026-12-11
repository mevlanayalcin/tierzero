import { NextResponse } from 'next/server';

export async function GET() {
  return NextResponse.json({
    ok: true,
    service: 'tierzero',
    runtime: 'aws-amplify-gen3',
    commit_sha: process.env.NEXT_PUBLIC_GIT_SHA || 'unknown',
    s3_scoped_integration: Boolean(process.env.BUCKET_NAME && process.env.BUCKET_REGION),
    backend_configured: Boolean(process.env.AMPLIFY_BACKEND_URL),
    timestamp: new Date().toISOString(),
  });
}
