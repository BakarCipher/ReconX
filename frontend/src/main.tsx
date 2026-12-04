import React, { lazy, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { MotionConfig } from 'motion/react'
import '@fontsource-variable/inter'
import '@fontsource-variable/space-grotesk'
import './style.css'
import { Landing } from './landing'
import { Loading } from './ui'

const Workspace = lazy(() => import('./workspace'))
const AuthPages = lazy(() => import('./auth-pages'))
const client = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 2000 } } })

createRoot(document.getElementById('root')!).render(
  <React.StrictMode><MotionConfig reducedMotion="user"><QueryClientProvider client={client}>
    <BrowserRouter><Suspense fallback={<Loading />}><Routes>
      <Route path="/" element={<Landing />} />
      {['/login', '/register', '/forgot-password', '/reset-password', '/verify-email'].map(path =>
        <Route path={path} key={path} element={<AuthPages />} />)}
      <Route path="/*" element={<Workspace />} />
    </Routes></Suspense></BrowserRouter>
  </QueryClientProvider></MotionConfig></React.StrictMode>,
)
