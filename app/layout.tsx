import type { Metadata, Viewport } from 'next'
import { Analytics } from '@vercel/analytics/next'
import './globals.css'

export const metadata: Metadata = {
  metadataBase: new URL('https://agentforge-theta-three.vercel.app'),
  title: 'vercheck — verification you can inspect',
  description:
    'Check an email address, domain or link against real DNS, HTTP, TLS and header signals, with every measurement shown.',
  applicationName: 'vercheck',
  keywords: ['verification', 'email verification', 'domain check', 'tls check', 'dns lookup'],
  alternates: { canonical: '/' },
  openGraph: {
    type: 'website',
    url: '/',
    siteName: 'vercheck',
    title: 'vercheck — verification you can inspect',
    description:
      'Real DNS, HTTP and TLS measurements for an email address, domain or link, with every signal shown and untested things marked untested.',
  },
  twitter: {
    card: 'summary_large_image',
    title: 'vercheck — verification you can inspect',
    description: 'Real DNS, HTTP and TLS measurements, with every signal shown.',
  },
  robots: { index: true, follow: true },
  icons: {
    icon: [
      { url: '/icon-light-32x32.png', media: '(prefers-color-scheme: light)' },
      { url: '/icon-dark-32x32.png', media: '(prefers-color-scheme: dark)' },
      { url: '/icon.svg', type: 'image/svg+xml' },
    ],
    apple: '/apple-icon.png',
  },
}

export const viewport: Viewport = {
  colorScheme: 'light dark',
  themeColor: [
    { media: '(prefers-color-scheme: light)', color: '#f7f8fb' },
    { media: '(prefers-color-scheme: dark)', color: '#0b0d12' },
  ],
}

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        {children}
        {process.env.NODE_ENV === 'production' && <Analytics />}
      </body>
    </html>
  )
}
