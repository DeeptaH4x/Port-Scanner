'use client';

import { useState } from 'react';
import { Shield, Wifi, AlertTriangle, CheckCircle, XCircle, Target, Zap } from 'lucide-react';

export default function Page() {
  const [url, setUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<any>(null);

  const onAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await fetch('/api/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error((data as any).error || 'Request failed');
      }
      const data = await res.json();
      setResult(data);
    } catch (err: any) {
      setError(err.message || 'Failed to analyze');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen bg-gradient-to-br from-slate-900 via-purple-900 to-slate-900">
      <div className="max-w-6xl mx-auto py-10 px-4">
        {/* Header */}
        <div className="text-center mb-10">
          <div className="flex items-center justify-center gap-3 mb-4">
            <Shield className="h-12 w-12 text-cyan-400" />
            <h1 className="text-4xl font-bold text-white">Cyber Port Scanner</h1>
            <Target className="h-12 w-12 text-red-400" />
          </div>
          <p className="text-xl text-gray-300">Advanced port scanning with attack vector analysis</p>
        </div>

        {/* Scan Form */}
        <div className="bg-slate-800/50 backdrop-blur-sm rounded-2xl p-8 mb-8 border border-slate-700">
          <form onSubmit={onAnalyze} className="flex gap-4">
            <div className="flex-1 relative">
              <Wifi className="absolute left-3 top-1/2 transform -translate-y-1/2 h-5 w-5 text-gray-400" />
              <input
                type="url"
                placeholder="https://target-website.com"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="w-full pl-12 pr-4 py-4 bg-slate-900/50 border border-slate-600 rounded-xl text-white placeholder-gray-400 focus:outline-none focus:ring-2 focus:ring-cyan-500 focus:border-transparent"
                required
              />
            </div>
            <button
              type="submit"
              disabled={loading}
              className="px-8 py-4 bg-gradient-to-r from-cyan-500 to-blue-600 text-white font-semibold rounded-xl hover:from-cyan-600 hover:to-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-all duration-200 flex items-center gap-2"
            >
              {loading ? (
                <>
                  <div className="animate-spin rounded-full h-5 w-5 border-b-2 border-white"></div>
                  Scanning...
                </>
              ) : (
                <>
                  <Zap className="h-5 w-5" />
                  Scan Target
                </>
              )}
            </button>
          </form>
        </div>

        {/* Error Display */}
        {error && (
          <div className="bg-red-900/50 border border-red-700 rounded-xl p-4 mb-6">
            <div className="flex items-center gap-2 text-red-400">
              <XCircle className="h-5 w-5" />
              <span className="font-semibold">Scan Failed</span>
            </div>
            <p className="text-red-300 mt-1">{error}</p>
          </div>
        )}

        {/* Results */}
        {result && (
          <div className="space-y-6">
            {/* Summary Card */}
            <div className="bg-slate-800/50 backdrop-blur-sm rounded-2xl p-6 border border-slate-700">
              <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                <CheckCircle className="h-6 w-6 text-green-400" />
                Scan Summary
              </h2>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
                <div className="bg-slate-900/50 rounded-lg p-4">
                  <div className="text-gray-400">Target URL</div>
                  <div className="text-white font-mono break-all">{result.url}</div>
                </div>
                <div className="bg-slate-900/50 rounded-lg p-4">
                  <div className="text-gray-400">HTTP Status</div>
                  <div className="text-white font-semibold">{result.status}</div>
                </div>
                {result.hostScanned && (
                  <div className="bg-slate-900/50 rounded-lg p-4">
                    <div className="text-gray-400">Host Scanned</div>
                    <div className="text-white font-mono">{result.hostScanned}</div>
                  </div>
                )}
              </div>
            </div>

            {/* Port Scan Results */}
            {Array.isArray(result.ports) && (
              <div className="bg-slate-800/50 backdrop-blur-sm rounded-2xl p-6 border border-slate-700">
                <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                  <Target className="h-6 w-6 text-cyan-400" />
                  Port Scan Results
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {result.ports.map((p: any) => (
                    <div key={p.port} className="bg-slate-900/50 rounded-lg p-4 flex items-center justify-between">
                      <div className="text-white">
                        <div className="font-semibold">Port {p.port}</div>
                        {p.responseTime && (
                          <div className="text-xs text-gray-400">{p.responseTime}</div>
                        )}
                      </div>
                      <div className={`px-3 py-1 rounded-full text-xs font-semibold ${
                        p.status === 'open' 
                          ? 'bg-green-400/20 text-green-400 border border-green-400/30' 
                          : 'bg-red-400/20 text-red-400 border border-red-400/30'
                      }`}>
                        {p.status}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Attack Vectors */}
            {Array.isArray(result.openPortDetails) && result.openPortDetails.length > 0 && (
              <div className="bg-slate-800/50 backdrop-blur-sm rounded-2xl p-6 border border-slate-700">
                <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                  <AlertTriangle className="h-6 w-6 text-orange-400" />
                  Attack Vectors
                </h2>
                <div className="space-y-4">
                  {result.openPortDetails.map((d: any) => (
                    <div key={d.port} className="bg-slate-900/50 rounded-lg p-4 border border-slate-600">
                      <div className="flex items-center gap-2 mb-3">
                        <div className="bg-orange-400/20 text-orange-400 px-2 py-1 rounded text-sm font-semibold">
                          Port {d.port}
                        </div>
                        <div className="text-gray-300">{d.service}</div>
                      </div>
                      {Array.isArray(d.attacks) && d.attacks.length > 0 ? (
                        <ul className="space-y-1">
                          {d.attacks.map((a: string, i: number) => (
                            <li key={i} className="text-gray-300 text-sm flex items-start gap-2">
                              <div className="w-1.5 h-1.5 bg-red-400 rounded-full mt-2 flex-shrink-0"></div>
                              {a}
                            </li>
                          ))}
                        </ul>
                      ) : (
                        <div className="text-gray-400 text-sm">No attack patterns cataloged.</div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Vulnerabilities */}
            {Array.isArray(result.vulnerabilities) && result.vulnerabilities.length > 0 && (
              <div className="bg-slate-800/50 backdrop-blur-sm rounded-2xl p-6 border border-slate-700">
                <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                  <Shield className="h-6 w-6 text-red-400" />
                  Vulnerabilities
                </h2>
                <div className="space-y-4">
                  {result.vulnerabilities.map((v: any, i: number) => (
                    <div key={i} className="bg-slate-900/50 rounded-lg p-4 border border-slate-600">
                      <div className="flex items-center gap-2 mb-2">
                        <div className="text-white font-semibold">{v.title}</div>
                        <div className={`px-2 py-1 rounded text-xs font-semibold uppercase ${
                          v.severity === 'critical' ? 'bg-red-400/20 text-red-400' :
                          v.severity === 'high' ? 'bg-orange-400/20 text-orange-400' :
                          v.severity === 'medium' ? 'bg-yellow-400/20 text-yellow-400' :
                          'bg-blue-400/20 text-blue-400'
                        }`}>
                          {v.severity}
                        </div>
                      </div>
                      <div className="text-gray-300 text-sm mb-2">{v.description}</div>
                      <div className="text-gray-400 text-sm">
                        <span className="font-semibold">Recommendation:</span> {v.recommendation}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Security Headers */}
            <div className="bg-slate-800/50 backdrop-blur-sm rounded-2xl p-6 border border-slate-700">
              <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                <Shield className="h-6 w-6 text-blue-400" />
                Security Analysis
              </h2>
              {Array.isArray(result.checks) && result.checks.length > 0 ? (
                <div className="space-y-4">
                  {result.checks.map((c: any) => (
                    <div key={c.id} className="bg-slate-900/50 rounded-lg p-4 border border-slate-600">
                      <div className="flex items-center gap-2 mb-2">
                        <div className="text-white font-semibold">{c.title}</div>
                        <div className={`px-2 py-1 rounded text-xs font-semibold uppercase ${
                          c.severity === 'high' ? 'bg-red-400/20 text-red-400' :
                          c.severity === 'medium' ? 'bg-yellow-400/20 text-yellow-400' :
                          'bg-blue-400/20 text-blue-400'
                        }`}>
                          {c.severity}
                        </div>
                      </div>
                      <div className="text-gray-300 text-sm mb-2">{c.description}</div>
                      <div className="text-gray-400 text-sm">
                        <span className="font-semibold">Recommendation:</span> {c.recommendation}
                      </div>
                      {c.evidence && (
                        <div className="text-gray-500 text-xs mt-2">
                          <span className="font-semibold">Evidence:</span> {c.evidence}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="text-gray-400">No obvious security header issues detected.</div>
              )}
            </div>

            {/* Additional Findings */}
            {Array.isArray(result.aiFindings) && result.aiFindings.length > 0 && (
              <div className="bg-slate-800/50 backdrop-blur-sm rounded-2xl p-6 border border-slate-700">
                <h2 className="text-2xl font-bold text-white mb-4 flex items-center gap-2">
                  <Zap className="h-6 w-6 text-purple-400" />
                  Additional Findings
                </h2>
                <div className="space-y-4">
                  {result.aiFindings.map((f: any, i: number) => (
                    <div key={i} className="bg-slate-900/50 rounded-lg p-4 border border-slate-600">
                      <div className="flex items-center gap-2 mb-2">
                        <div className="text-white font-semibold">{f.title}</div>
                        <div className={`px-2 py-1 rounded text-xs font-semibold uppercase ${
                          f.severity === 'critical' ? 'bg-red-400/20 text-red-400' :
                          f.severity === 'high' ? 'bg-orange-400/20 text-orange-400' :
                          f.severity === 'medium' ? 'bg-yellow-400/20 text-yellow-400' :
                          'bg-blue-400/20 text-blue-400'
                        }`}>
                          {f.severity}
                        </div>
                      </div>
                      <div className="text-gray-300 text-sm mb-2">{f.description}</div>
                      {f.evidence && (
                        <div className="text-gray-500 text-xs mb-2">
                          <span className="font-semibold">Evidence:</span> {f.evidence}
                        </div>
                      )}
                      <div className="text-gray-400 text-sm">
                        <span className="font-semibold">Recommendation:</span> {f.recommendation}
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}


