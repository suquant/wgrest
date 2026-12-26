import type { AppProps } from 'next/app'
import Head from 'next/head'
import '../wgrest.css'

export default function Root({ Component, pageProps }: AppProps) {
  return (
    <>
      <Head>
        <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
      </Head>
      <Component {...pageProps} />
    </>
  )
}
