import React, { Suspense, lazy } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Navigate, Outlet, Route, Routes } from 'react-router-dom'
import './styles.css'
import { AuthProvider, Shell, ToastProvider, Skeleton } from './ui'
import { Landing, Login, Register } from './Public'
import { ForgotPassword, ResetPassword, VerifyEmail, Invite, NoOrganization } from './Auth'
import { FooterLight } from './Footer'
import { LangProvider } from './i18n'

// Pages de l'espace chargées à la demande : la page d'accueil et l'authentification restent légères
const lazyPage = <T extends Record<string, any>>(load: () => Promise<T>, name: keyof T) => lazy(() => load().then((mod) => ({ default: mod[name] })))
const Dashboard = lazyPage(() => import('./Workspace'), 'Dashboard')
const Projects = lazyPage(() => import('./Workspace'), 'Projects')
const ProjectReport = lazyPage(() => import('./ProjectReport'), 'ProjectReport')
const Scans = lazyPage(() => import('./Audits'), 'Scans')
const ScanDetail = lazyPage(() => import('./Audits'), 'ScanDetail')
const Findings = lazyPage(() => import('./Audits'), 'Findings')
const Reports = lazyPage(() => import('./Audits'), 'Reports')
const Monitoring = lazyPage(() => import('./Monitoring'), 'Monitoring')
const Servers = lazyPage(() => import('./Servers'), 'Servers')
const Help = lazyPage(() => import('./Help'), 'Help')
const Notifications = lazyPage(() => import('./Admin'), 'Notifications')
const Members = lazyPage(() => import('./Admin'), 'Members')
const Billing = lazyPage(() => import('./Admin'), 'Billing')
const Settings = lazyPage(() => import('./Admin'), 'Settings')
const SuperAdmin = lazyPage(() => import('./SuperAdmin'), 'SuperAdmin')
const Fallback = () => <div className="main" style={{ margin: '0 auto' }}><Skeleton kind="cards" n={5} /><div style={{ height: 18 }} /><Skeleton /></div>

const PublicLayout = () => <div className="pubpage"><div className="pubpage-body"><Outlet /></div><FooterLight /></div>

try {
  document.documentElement.dataset.theme = localStorage.getItem('sx-theme') ?? 'light'
} catch {
  document.documentElement.dataset.theme = 'light'
}

createRoot(document.getElementById('root')!).render(
  <BrowserRouter>
    <LangProvider>
    <ToastProvider>
      <AuthProvider>
        <Suspense fallback={<Fallback />}>
        <Routes>
          <Route path="/" element={<Landing />} />
          <Route element={<PublicLayout />}>
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />
            <Route path="/forgot-password" element={<ForgotPassword />} />
            <Route path="/reset-password" element={<ResetPassword />} />
            <Route path="/verify-email" element={<VerifyEmail />} />
            <Route path="/invite" element={<Invite />} />
            <Route path="/no-organization" element={<NoOrganization />} />
          </Route>
          <Route path="/admin" element={<SuperAdmin />} />
          <Route path="/app" element={<Shell />}>
            <Route index element={<Dashboard />} />
            <Route path="projects" element={<Projects />} />
            <Route path="projects/:id/report" element={<ProjectReport />} />
            <Route path="servers" element={<Servers />} />
            <Route path="help" element={<Help />} />
            <Route path="scans" element={<Scans />} />
            <Route path="scans/:id" element={<ScanDetail />} />
            <Route path="findings" element={<Findings />} />
            <Route path="monitoring" element={<Monitoring />} />
            <Route path="reports" element={<Reports />} />
            <Route path="notifications" element={<Notifications />} />
            <Route path="members" element={<Members />} />
            <Route path="billing" element={<Billing />} />
            <Route path="settings" element={<Settings />} />
          </Route>
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
        </Suspense>
      </AuthProvider>
    </ToastProvider>
    </LangProvider>
  </BrowserRouter>,
)
