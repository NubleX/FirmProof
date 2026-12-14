import { IoTPage } from './pages/IoTPage';

export function App() {
  return (
    <>
      <header className="ld-header">
        <a className="ld-brand" href="/">
          <img className="ld-brand__mark" src="/favicon.svg" width={34} height={34} alt="ID ArtCraft" />
          <span className="ld-brand__text">
            FirmProof
            <small>Secure IoT Ledger - ID ArtCraft</small>
          </span>
        </a>
        <nav className="flex gap-5 text-xs uppercase tracking-widest" style={{ fontFamily: 'var(--mono)' }} aria-label="Main">
          <a href="/" aria-current="page">
            Console
          </a>
          <a href="https://idarti.com/" style={{ color: 'var(--fg-2)' }}>
            idarti.com
          </a>
        </nav>
      </header>
      <main className="mx-auto w-full max-w-6xl px-3 py-6 sm:px-6">
        <IoTPage />
      </main>
      <footer
        className="flex flex-wrap justify-between gap-4 border-t px-6 py-6 text-xs tracking-widest"
        style={{ borderColor: 'var(--border)', color: 'var(--fg-3)', fontFamily: 'var(--mono)' }}
      >
        <span>FirmProof - ID ArtCraft - Prague - EU</span>
        <span>
          <a href="https://idarti.com/privacy">Privacy</a> - <a href="https://idarti.com/contact">Contact</a>
        </span>
      </footer>
    </>
  );
}
