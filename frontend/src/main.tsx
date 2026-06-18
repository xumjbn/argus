import { createRoot } from 'react-dom/client';
import './index.css';
import App from './App.tsx';

// 屏蔽无害的 "ResizeObserver loop ..." 报错浮层
window.addEventListener('error', (e: ErrorEvent) => {
  if (e.message && e.message.includes('ResizeObserver loop')) {
    e.stopImmediatePropagation();
    e.preventDefault();
  }
});

createRoot(document.getElementById('root')!).render(<App />);
