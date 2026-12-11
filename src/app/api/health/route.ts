import { NextResponse } from 'next/server';
import { BUILD_RELEASE } from '@/lib/build-info';

export async function GET() {
  const backendUrl = process.env.AMPLIFY_BACKEND_URL || '';
  return NextResponse.json({
    ok: true,
    service: 'tierzero',
    runtime: 'aws-amplify-gen3',
    release: BUILD_RELEASE,
    s3_scoped_integration: Boolean(process.env.BUCKET_NAME && process.env.BUCKET_REGION),
    backend_configured: Boolean(backendUrl && !backendUrl.includes('localhost')),
    timestamp: new Date().toISOString(),
  });
}
