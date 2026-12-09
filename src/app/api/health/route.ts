import { NextResponse } from 'next/server';

export async function GET() {
  return NextResponse.json({
    ok: true,
    service: 'tierzero',
    runtime: 'aws-amplify-gen3',
    s3_scoped_integration: Boolean(process.env.BUCKET_NAME),
    backend_configured: Boolean(process.env.AMPLIFY_BACKEND_URL),
    timestamp: new Date().toISOString(),
  });
}
