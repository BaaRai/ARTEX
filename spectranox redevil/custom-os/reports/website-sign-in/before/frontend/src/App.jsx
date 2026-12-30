import { site } from './data/site.js'
import { lazy, Suspense, useEffect } from 'react'
import ContactModalProvider from './components/ContactModal.jsx'
import { Routes, Route, useLocation, Navigate, useParams } from 'react-router-dom'
import Layout from './components/Layout.jsx'
import ScrollToTop from './components/ScrollToTop.jsx'
import { HeroGate } from './lib/heroReady.js'
import CmsMediaLayer from './cms/CmsMediaLayer.jsx'
import { onRouteChange } from './lib/versionWatch.js'
import Home from './pages/Home.jsx'

// Service landing pages are code-split (lazy) so they don't bloat the initial bundle.
// Only the home page ships with the first download; every other page arrives when it is opened.
const Services = lazy(() => import('./pages/Services.jsx'))
const ServiceDetail = lazy(() => import('./pages/ServiceDetail.jsx'))
const Products = lazy(() => import('./pages/Products.jsx'))
const Projects = lazy(() => import('./pages/Projects.jsx'))
const ProjectShowcaseDetail = lazy(() => import('./pages/ProjectShowcaseDetail.jsx'))
const About = lazy(() => import('./pages/About.jsx'))
const Contact = lazy(() => import('./pages/Contact.jsx'))
const Careers = lazy(() => import('./pages/Careers.jsx'))
const JobDetail = lazy(() => import('./pages/JobDetail.jsx'))
const LegalPage = lazy(() => import('./pages/LegalPage.jsx'))
const LegalHome = lazy(() => import('./pages/LegalPage.jsx').then((m) => ({ default: m.LegalHome })))
const Verify = lazy(() => import('./pages/Verify.jsx'))
const Faq = lazy(() => import('./pages/Faq.jsx'))
const WebDevelopment = lazy(() => import('./pages/WebDevelopment.jsx'))
const AppDevelopment = lazy(() => import('./pages/AppDevelopment.jsx'))

const CyberSecurity = lazy(() => import('./pages/CyberSecurity.jsx'))
const DroneDevelopment = lazy(() => import('./pages/DroneDevelopment.jsx'))
const IotDevelopment = lazy(() => import('./pages/IotDevelopment.jsx'))
const UiUxDesign = lazy(() => import('./pages/UiUxDesign.jsx'))
const SocialMediaManagement = lazy(() => import('./pages/SocialMediaManagement.jsx'))
const DigitalMarketing = lazy(() => import('./pages/DigitalMarketing.jsx'))
const HowWeWork = lazy(() => import('./pages/HowWeWork.jsx'))
const BusinessConsulting = lazy(() => import('./pages/BusinessConsulting.jsx'))
const AiAutomation = lazy(() => import('./pages/AiAutomation.jsx'))
const SoftwareDevelopment = lazy(() => import('./pages/SoftwareDevelopment.jsx'))
const SecurityOs = lazy(() => import('./pages/SecurityOs.jsx'))
const Portal = lazy(() => import('./pages/Portal.jsx'))
/* The auth pages are the only thing that pulls in Firebase (150KB). Loading
   them lazily keeps that off the critical path for every visitor who is
   just reading the site. */
const Sigin = lazy(() => import('./pages/Sigin.jsx'))
const Signup = lazy(() => import('./pages/Signup.jsx'))
const ForgotPassword = lazy(() => import('./pages/ForgotPassword.jsx'))
const ResetPassword = lazy(() => import('./pages/ResetPassword.jsx'))
import NotFound from './pages/NotFound.jsx'
import Analytics from './components/Analytics.jsx'
import WhatsAppButton from './components/WhatsAppButton.jsx'
import ClientTabBar from './components/ClientTabBar.jsx'

/* The site icon is declared once in index.html (the logo, cut to favicon
   sizes, 2026-11-30). A FaviconManager used to re-point the first icon link
   at the full 464px logo on every navigation; it would override those
   tags, so it is gone. Titles are owned by <Seo>. */

/* Tells the update watcher about every navigation inside the site: the safe
   moment to apply a waiting update, and a cheap moment to look for a new one.
   popstate alone only covers Back/Forward, not link clicks. */
function VersionWatchOnRoute() {
  const { pathname } = useLocation();
  useEffect(() => {
    onRouteChange();
  }, [pathname]);
  return null;
}

/* A dark placeholder while an auth chunk arrives, so the page does not
   flash white on a slow connection. */
function AuthPage({ children }) {
  return <Suspense fallback={<div className="min-h-screen bg-[#060818]" />}>{children}</Suspense>
}

/* The portal is a light app (#F8FAFC, Portal.jsx T.bgApp). Its chunk used to
   load behind a dark navy screen, so every portal visit flashed dark first.
   Same background as the portal, with a small spinner in the middle. */
function PortalFallback() {
  return (
    <div className="grid min-h-screen place-items-center bg-[#060b16]" role="status" aria-label="Loading">
      <div className="size-7 animate-spin rounded-full border-2 border-slate-200 border-t-blue-600" />
    </div>
  )
}

/* The page background behind everything (body is the dark site colour) also
   follows the portal, so nothing dark shows around or under it while it
   loads or scrolls. index.html sets the same class before the first paint. */
function PortalBackground() {
  const { pathname } = useLocation()
  useEffect(() => {
    document.documentElement.classList.toggle('sx-portal', /^\/portal(\/|$)/.test(pathname))
  }, [pathname])
  return null
}

/* Case-study links shared before the rename point at /projects/:id.
   Navigate cannot substitute a param, so carry it across by hand. */
function LegacyProjectRedirect() {
  const { id } = useParams()
  return <Navigate to={site.portfolio ? `/portfolio/${id}` : '/products'} replace />
}

export default function App() {
  return (
    <ContactModalProvider>
      {/* Both live inside the router: each needs the current route, one to
          record it and the other to name it in the WhatsApp message. */}
      <Analytics />
      <WhatsAppButton />
      {/* Bottom tab bar for a signed-in client on a phone. Mounted here so it
          spans the marketing site and the portal from one place. */}
      <ClientTabBar />
      <VersionWatchOnRoute />
      <PortalBackground />
      <ScrollToTop />
      {/* Holds every page's animations until it has loaded (lib/heroReady.js). */}
      <HeroGate />
      {/* Applies the Static Page (CMS) image/video decisions to every page. */}
      <CmsMediaLayer />
      <Routes>
        <Route path="/login" element={<AuthPage><Sigin /></AuthPage>} />
        <Route path="/signup" element={<AuthPage><Signup /></AuthPage>} />
        <Route path="/forgot-password" element={<AuthPage><ForgotPassword /></AuthPage>} />
        <Route path="/reset-password" element={<AuthPage><ResetPassword /></AuthPage>} />

        <Route path="/" element={<Layout />}>
          <Route index element={<Home />} />
          <Route path="services" element={<Services />} />
          <Route path="services/website-development" element={<WebDevelopment />} />
          <Route path="services/app-development" element={<AppDevelopment />} />
          <Route path="services/cyber-security" element={<CyberSecurity />} />
          <Route path="services/drone-development" element={<DroneDevelopment />} />
          <Route path="services/iot-development" element={<IotDevelopment />} />
          <Route path="services/ui-ux-design" element={<UiUxDesign />} />
          <Route path="services/social-media-management" element={<SocialMediaManagement />} />
          <Route path="services/digital-marketing" element={<DigitalMarketing />} />
          <Route path="how-we-work" element={<HowWeWork />} />
          <Route path="services/business-consulting" element={<BusinessConsulting />} />
          <Route path="services/ai-automation" element={<AiAutomation />} />
          <Route path="/services/software-development" element={<SoftwareDevelopment />} />
          <Route path="services/:slug" element={<ServiceDetail />} />
          <Route path="products" element={<Products />} />
          {/* The old detail pages (pages/ProductDetail.jsx) showed placeholder prices: hidden 2026-12-19 at the owner's request. */}
          <Route path="products/soc" element={<Navigate to="/products?product=soc" replace />} />
          <Route path="products/learn" element={<Navigate to="/products?product=powerlms" replace />} />
          <Route path="products/:slug" element={<Navigate to="/products" replace />} />
          <Route path="portfolio" element={site.portfolio ? <Projects /> : <Navigate to="/products" replace />} />
          <Route path="portfolio/:id" element={site.portfolio ? <ProjectShowcaseDetail /> : <Navigate to="/products" replace />} />
          {/* /projects was the old address for this page; keep it working. */}
          <Route path="projects" element={<Navigate to="/portfolio" replace />} />
          <Route path="projects/:id" element={<LegacyProjectRedirect />} />
          <Route path="about" element={<About />} />
          <Route path="contact" element={<Contact />} />
          <Route path="careers" element={<Careers />} />
          <Route path="careers/:slug" element={<JobDetail />} />
          <Route path="legal" element={<LegalHome />} />
          {['terms', 'privacy', 'refund', 'cookies', 'licences', 'acceptable-use', 'responsible-disclosure', 'gdpr'].map((s) => <Route key={s} path={s} element={<LegalPage slug={s} />} />)}
          <Route path="licenses" element={<Navigate to="/licences" replace />} />
          <Route path="verify" element={<Navigate to="/verify/employee" replace />} />
          <Route path="verify/employee" element={<Verify what="employee" />} />
          <Route path="verify/document" element={<Verify what="document" />} />
          {/* The addresses built into Spectranox Security OS itself. */}
          <Route path="securityos" element={<SecurityOs />} />
          <Route path="securityos/updates" element={<Navigate to="/securityos/documentation#updates" replace />} />
          <Route path="securityos/:page" element={<SecurityOs />} />
          <Route path="faqs" element={<Faq />} />
          <Route path="*" element={<NotFound />} />
        </Route>
        {/* Standalone full-screen pages — no shared Navbar/Footer. */}
        <Route
          path="portal/*"
          element={
            <Suspense fallback={<PortalFallback />}>
              <Portal />
            </Suspense>
          }
        />

      </Routes>
    </ContactModalProvider>
  )
}
