// The demo (demo/build.mjs) stands under a path of its own and is written beside the page.
const demo = process.env.WGREST_DEMO

export default {
  ...(demo && { basePath: demo, distDir: 'demo-out' }),
  output: 'export',
  // Two builds of one source are equal.
  generateBuildId: () => 'wgr',
  trailingSlash: true,
  images: { unoptimized: true },
  typescript: { ignoreBuildErrors: true }, // `npm run typecheck` is the check
}
