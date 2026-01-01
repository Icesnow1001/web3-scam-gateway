const express = require('express');
const cors = require('cors');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3001;

// 中間件
app.use(cors());
app.use(express.json());

// 模擬數據
const mockWhitelist = [
  { domain: 'uniswap.org', name: 'Uniswap', verified: true, level: 'L3' },
  { domain: 'aave.com', name: 'Aave', verified: true, level: 'L3' },
  { domain: 'opensea.io', name: 'OpenSea', verified: true, level: 'L3' },
  { domain: 'binance.com', name: 'Binance', verified: true, level: 'L3' }
];

const mockBlacklist = [
  { target: 'uniswap-secure.com', reports: 47, loss: 'HK$520k' },
  { target: 'metamask-verify.net', reports: 32, loss: 'HK$300k' },
  { target: 'wallet-connect.org', reports: 25, loss: 'HK$200k' },
  { target: '0x1234abcd...', reports: 18, loss: 'HK$150k' }
];

const mockReports = [
  { id: 1, target: 'uniswap-secure.com', title: '假冒 Uniswap', votes: 47, status: 'confirmed' },
  { id: 2, target: 'fake-investment.com', title: '假投資平台', votes: 32, status: 'pending' },
  { id: 3, target: '0xscamaddress...', title: '詐騙錢包地址', votes: 25, status: 'confirmed' }
];

// ========== 路由 ==========

// 主頁
app.get('/', (req, res) => {
  res.json({
    message: '��️ Web3 Scam Gateway API',
    version: '1.0.0',
    status: 'running',
    endpoints: {
      health: '/health',
      check: '/api/check',
      report: '/api/report',
      stats: '/api/stats',
      whitelist: '/api/whitelist'
    }
  });
});

// 健康檢查
app.get('/health', (req, res) => {
  res.json({
    status: 'healthy',
    timestamp: new Date().toISOString(),
    uptime: process.uptime()
  });
});

// 風險檢查
app.post('/api/check', (req, res) => {
  const { target } = req.body;
  
  if (!target) {
    return res.status(400).json({ error: '請提供目標網址或地址' });
  }
  
  console.log(`��� 檢查: ${target}`);
  
  // 檢查白名單
  const whitelistMatch = mockWhitelist.find(item => 
    target.includes(item.domain) || item.domain.includes(target)
  );
  
  // 檢查黑名單
  const blacklistMatch = mockBlacklist.find(item => 
    target.includes(item.target) || item.target.includes(target)
  );
  
  let result = {
    target,
    checkedAt: new Date().toISOString()
  };
  
  if (whitelistMatch) {
    result.riskLevel = 'LOW';
    result.isWhitelisted = true;
    result.verificationLevel = whitelistMatch.level;
    result.reasons = ['✅ 此域名在信任白名單中'];
    result.recommendations = ['可以安全訪問'];
  } else if (blacklistMatch) {
    result.riskLevel = 'HIGH';
    result.isBlacklisted = true;
    result.reports = blacklistMatch.reports;
    result.estimatedLoss = blacklistMatch.loss;
    result.reasons = [`��� ${blacklistMatch.reports} 人舉報此目標`];
    result.recommendations = ['強烈建議不要繼續操作'];
  } else {
    // 模擬風險分析
    const scamKeywords = ['free', 'claim', 'airdrop', 'reward', 'urgent', 'limited'];
    const hasScamKeyword = scamKeywords.some(keyword => 
      target.toLowerCase().includes(keyword)
    );
    
    if (hasScamKeyword) {
      result.riskLevel = 'MEDIUM';
      result.reasons = ['⚠️ 包含可疑關鍵詞'];
      result.recommendations = ['建議謹慎操作，先進行小額測試'];
    } else {
      result.riskLevel = 'LOW';
      result.reasons = ['未發現明顯風險'];
      result.recommendations = ['可以謹慎操作'];
    }
    
    result.isWhitelisted = false;
    result.isBlacklisted = false;
  }
  
  res.json(result);
});

// 提交舉報
app.post('/api/report', (req, res) => {
  const { target, title, description } = req.body;
  
  if (!target || !title) {
    return res.status(400).json({ error: '請提供目標和標題' });
  }
  
  const newReport = {
    id: mockReports.length + 1,
    target,
    title,
    description: description || '沒有提供詳細描述',
    votes: 1,
    status: 'pending',
    createdAt: new Date().toISOString()
  };
  
  mockReports.push(newReport);
  
  res.status(201).json({
    success: true,
    message: '舉報已提交',
    reportId: newReport.id,
    nextSteps: [
      '等待社群投票確認',
      '達到10票贊成後將加入黑名單'
    ]
  });
});

// 獲取統計數據
app.get('/api/stats', (req, res) => {
  const confirmedReports = mockReports.filter(r => r.status === 'confirmed').length;
  const pendingReports = mockReports.filter(r => r.status === 'pending').length;
  
  res.json({
    totalReports: mockReports.length,
    confirmedReports,
    pendingReports,
    whitelistCount: mockWhitelist.length,
    blacklistCount: mockBlacklist.length,
    recentReports: mockReports.slice(-5).reverse()
  });
});

// 白名單查詢
app.get('/api/whitelist', (req, res) => {
  res.json({
    count: mockWhitelist.length,
    entities: mockWhitelist
  });
});

// 啟動伺服器
app.listen(PORT, () => {
  console.log(`
  ��� Web3 Scam Gateway API 已啟動！
  
  ��� 本地地址: http://localhost:${PORT}
  ��� 健康檢查: http://localhost:${PORT}/health
  ��� API 文檔: http://localhost:${PORT}/
  
  ��� 環境: ${process.env.NODE_ENV}
  ⏰ 時間: ${new Date().toISOString()}
  `);
  
  console.log(`
  測試命令:
  curl http://localhost:${PORT}/health
  curl -X POST http://localhost:${PORT}/api/check -H "Content-Type: application/json" -d '{"target":"uniswap.org"}'
  curl -X POST http://localhost:${PORT}/api/check -H "Content-Type: application/json" -d '{"target":"uniswap-secure.com"}'
  `);
});
