import React from 'react';

interface IconProps {
  className?: string;
}

export const PasskeyIcon: React.FC<IconProps> = ({ className = 'h-6 w-6' }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2} className={className} aria-hidden="true">
    <circle cx="9" cy="8" r="4" />
    <path d="M2 20c0-3.3 3.1-5 7-5 1.1 0 2.2.2 3.1.5" strokeLinecap="round" />
    <circle cx="17.5" cy="14.5" r="2.5" />
    <path d="M19.5 16.5L22 19m-1.5-1.5L22 16" strokeLinecap="round" />
  </svg>
);

export const LockIcon: React.FC<IconProps> = ({ className = 'h-6 w-6' }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2} className={className} aria-hidden="true">
    <rect x="4" y="11" width="16" height="10" rx="2" />
    <path d="M8 11V7a4 4 0 118 0v4" strokeLinecap="round" />
  </svg>
);

export const ShieldCheckIcon: React.FC<IconProps> = ({ className = 'h-6 w-6' }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2} className={className} aria-hidden="true">
    <path d="M12 3l7 3v5c0 4.6-3 8.5-7 10-4-1.5-7-5.4-7-10V6l7-3z" strokeLinejoin="round" />
    <path d="M9 12l2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);

export const VaultIcon: React.FC<IconProps> = ({ className = 'h-6 w-6' }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2} className={className} aria-hidden="true">
    <rect x="3" y="4" width="18" height="16" rx="2.5" />
    <circle cx="12" cy="12" r="3.5" />
    <path d="M12 8.5V7m0 10v-1.5M8.5 12H7m10 0h-1.5" strokeLinecap="round" />
  </svg>
);

export const SignOutIcon: React.FC<IconProps> = ({ className = 'h-6 w-6' }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2} className={className} aria-hidden="true">
    <path d="M10 17l5-5-5-5M15 12H3" strokeLinecap="round" strokeLinejoin="round" />
    <path d="M14 4h5a2 2 0 012 2v12a2 2 0 01-2 2h-5" strokeLinecap="round" />
  </svg>
);

export const GestureWaveIcon: React.FC<IconProps> = ({ className = 'h-6 w-6' }) => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2.2} className={className} aria-hidden="true">
    <path d="M6 12V6a1.5 1.5 0 013 0v5m0-6.5a1.5 1.5 0 013 0V11m0-5.5a1.5 1.5 0 013 0V12m0-4a1.5 1.5 0 013 0v6a6 6 0 01-12 0v-2z" strokeLinecap="round" strokeLinejoin="round" />
  </svg>
);
