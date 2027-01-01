export default function HeroPipelineArt() {
  return (
    <div className="hero-art-wrap" aria-hidden="true">
      <svg
        className="hero-art-svg"
        viewBox="0 0 600 470"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
      >
        <defs>
          <radialGradient id="hubGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#3b82f6" stopOpacity="0.65" />
            <stop offset="55%" stopColor="#1e40af" stopOpacity="0.22" />
            <stop offset="100%" stopColor="#050c21" stopOpacity="0" />
          </radialGradient>

          <linearGradient id="tubeBlue" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#4f8fff" />
            <stop offset="50%" stopColor="#1d4ed8" />
            <stop offset="100%" stopColor="#0c2260" />
          </linearGradient>

          <linearGradient id="tubeCoral" x1="0" y1="0" x2="1" y2="0.6">
            <stop offset="0%" stopColor="#ff7347" />
            <stop offset="50%" stopColor="#e84925" />
            <stop offset="100%" stopColor="#8b220c" />
          </linearGradient>

          <linearGradient id="tubeGold" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#ffd45c" />
            <stop offset="55%" stopColor="#e5a21d" />
            <stop offset="100%" stopColor="#8c5b04" />
          </linearGradient>

          <linearGradient id="metalRing" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#e6eeff" stopOpacity="0.88" />
            <stop offset="45%" stopColor="#7a93c7" stopOpacity="0.55" />
            <stop offset="100%" stopColor="#1e2d52" stopOpacity="0.4" />
          </linearGradient>

          <linearGradient id="columnRod" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#1d2b4e" />
            <stop offset="45%" stopColor="#d9e4ff" />
            <stop offset="100%" stopColor="#1b2b52" />
          </linearGradient>

          <radialGradient id="orbCoral" cx="35%" cy="30%" r="70%">
            <stop offset="0%" stopColor="#ff9468" />
            <stop offset="50%" stopColor="#f0512a" />
            <stop offset="100%" stopColor="#7f1d0d" />
          </radialGradient>

          <radialGradient id="orbBlue" cx="35%" cy="30%" r="70%">
            <stop offset="0%" stopColor="#8cc0ff" />
            <stop offset="55%" stopColor="#2563eb" />
            <stop offset="100%" stopColor="#0f2568" />
          </radialGradient>

          <filter id="softGlow" x="-40%" y="-40%" width="180%" height="180%">
            <feGaussianBlur stdDeviation="8" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Ambient radial light behind sculpture */}
        <circle cx="290" cy="210" r="210" fill="url(#hubGlow)" />

        {/* Sweeping outer metallic wheel rails */}
        <path
          d="M 190 48 A 145 145 0 0 0 190 250"
          stroke="url(#metalRing)"
          strokeWidth="4"
          strokeLinecap="round"
        />
        <path
          d="M 172 68 A 120 120 0 0 0 172 228"
          stroke="url(#tubeBlue)"
          strokeWidth="12"
          strokeLinecap="round"
          opacity="0.92"
        />
        <path
          d="M 155 128 A 102 102 0 0 0 218 228"
          stroke="url(#tubeCoral)"
          strokeWidth="10"
          strokeLinecap="round"
        />
        <path
          d="M 122 104 A 118 118 0 0 0 126 196"
          stroke="url(#tubeGold)"
          strokeWidth="6"
          strokeLinecap="round"
          opacity="0.9"
        />

        {/* Upper sweeping right exit tracks */}
        <path
          d="M 278 134 C 370 132, 430 148, 560 96"
          stroke="url(#tubeCoral)"
          strokeWidth="7"
          strokeLinecap="round"
        />
        <path
          d="M 280 142 C 380 142, 445 162, 565 112"
          stroke="url(#metalRing)"
          strokeWidth="2.5"
          opacity="0.65"
        />

        {/* Diagonal yellow/white conduit chute */}
        <path
          d="M 225 182 C 315 190, 382 225, 432 308"
          stroke="url(#tubeBlue)"
          strokeWidth="20"
          strokeLinecap="round"
          opacity="0.82"
        />
        <path
          d="M 225 182 C 315 190, 382 225, 432 308"
          stroke="#e6eeff"
          strokeWidth="3"
          strokeLinecap="round"
          opacity="0.7"
        />
        <path
          d="M 358 224 C 392 246, 412 268, 428 298"
          stroke="url(#tubeGold)"
          strokeWidth="9"
          strokeLinecap="round"
        />

        {/* Right blue pipe loop */}
        <path
          d="M 412 200 L 548 200 C 568 200, 568 242, 540 242 L 486 242 C 460 242, 458 292, 488 308 C 520 326, 548 312, 558 286"
          stroke="url(#tubeBlue)"
          strokeWidth="16"
          strokeLinecap="round"
          strokeLinejoin="round"
          opacity="0.9"
        />
        <path
          d="M 442 292 C 446 348, 492 372, 536 334"
          stroke="url(#metalRing)"
          strokeWidth="2.5"
          opacity="0.72"
        />

        {/* Coral accent bend under right loop */}
        <path
          d="M 418 320 C 420 364, 464 388, 502 362"
          stroke="url(#tubeCoral)"
          strokeWidth="12"
          strokeLinecap="round"
          opacity="0.92"
        />

        {/* Wheel spokes radiating from hub */}
        <g stroke="url(#metalRing)" strokeWidth="2.5" opacity="0.78">
          <line x1="210" y1="138" x2="122" y2="82" />
          <line x1="210" y1="138" x2="112" y2="152" />
          <line x1="210" y1="138" x2="154" y2="232" />
        </g>

        {/* Central rotating hub ring */}
        <circle cx="212" cy="138" r="34" fill="#0d2159" stroke="url(#tubeBlue)" strokeWidth="10" />
        <circle cx="212" cy="138" r="19" fill="#040814" stroke="#7fb2ff" strokeWidth="2" opacity="0.9" />

        {/* Vertical chrome shaft / stack */}
        <rect x="206" y="168" width="12" height="190" rx="6" fill="url(#columnRod)" />

        {/* Stacked tactile blocks along central column */}
        <rect x="176" y="218" width="72" height="22" rx="6" fill="url(#tubeBlue)" stroke="#93c5fd" strokeOpacity="0.45" />
        <rect x="184" y="250" width="56" height="20" rx="6" fill="url(#tubeGold)" stroke="#fde68a" strokeOpacity="0.45" />
        <rect x="172" y="280" width="80" height="22" rx="6" fill="#2c3d68" stroke="#93b4f5" strokeOpacity="0.38" />
        <rect x="180" y="314" width="64" height="24" rx="7" fill="url(#tubeCoral)" stroke="#ffb499" strokeOpacity="0.45" filter="url(#softGlow)" />
        <rect x="172" y="346" width="80" height="22" rx="6" fill="url(#tubeBlue)" stroke="#93c5fd" strokeOpacity="0.45" />

        {/* Coiled spring base */}
        <g stroke="url(#metalRing)" strokeWidth="3.2" fill="none" strokeLinecap="round">
          <ellipse cx="212" cy="378" rx="34" ry="8" />
          <ellipse cx="212" cy="390" rx="34" ry="8" />
          <ellipse cx="212" cy="402" rx="34" ry="8" />
          <ellipse cx="212" cy="414" rx="34" ry="8" />
        </g>

        {/* Bottom wave conveyor track (ribbing bars) */}
        <g stroke="#2962e8" strokeWidth="5.5" strokeLinecap="round" opacity="0.88">
          <line x1="120" y1="432" x2="140" y2="412" />
          <line x1="142" y1="422" x2="162" y2="402" />
          <line x1="164" y1="414" x2="184" y2="394" />
          <line x1="186" y1="408" x2="206" y2="388" />
          <line x1="208" y1="404" x2="228" y2="384" />
          <line x1="230" y1="402" x2="250" y2="382" />
          <line x1="252" y1="402" x2="272" y2="382" />
          <line x1="274" y1="404" x2="294" y2="384" />
          <line x1="296" y1="408" x2="316" y2="388" />
          <line x1="318" y1="414" x2="338" y2="394" />
          <line x1="340" y1="422" x2="360" y2="402" />
          <line x1="362" y1="430" x2="382" y2="410" />
          <line x1="384" y1="438" x2="404" y2="418" />
          <line x1="406" y1="444" x2="426" y2="424" />
          <line x1="428" y1="446" x2="448" y2="426" />
          <line x1="450" y1="442" x2="470" y2="422" />
        </g>

        {/* Rolling spheres (tactile focal points) */}
        <circle cx="436" cy="368" r="24" fill="url(#orbCoral)" />
        <circle cx="427" cy="358" r="6" fill="#ffd2be" opacity="0.55" />

        <circle cx="478" cy="276" r="14" fill="url(#orbBlue)" />
        <circle cx="473" cy="271" r="3.5" fill="#d9ecff" opacity="0.7" />
      </svg>

      {/* Crisp floating speech bubbles matching reference composition */}
      <div className="art-bubble white b1">
        Ready to inspect a binary?
        <span className="art-bubble-sub">STAGE 01 · DROP FILE</span>
      </div>

      <div className="art-bubble blue b2">
        PE · ELF · APK · PCAP
      </div>

      <div className="art-bubble white b3">
        SHA-256, headers &amp; strings extracted locally.
        <span className="art-bubble-sub">WEB CRYPTO · PARSER</span>
      </div>

      <div className="art-bubble blue b4">
        Entropy &amp; hex ready!
      </div>

      <div className="art-bubble white b5">
        Zero fake data.
        <span className="art-bubble-sub">100% BROWSER-SIDE PASS</span>
      </div>
    </div>
  );
}
