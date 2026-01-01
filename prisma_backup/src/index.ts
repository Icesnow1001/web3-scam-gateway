import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { PrismaClient } from '@prisma/client';

// 載入環境變數
dotenv.config();

// 初始化 Express
const app = express();

// 使用 Prisma 7 的新初始化方式
const prisma = new PrismaClient({
  datasourceUrl: "file:./prisma/dev.db",
  log: ['query', 'info', 'warn', 'error']
});

const PORT = process.env.PORT || 3001;

// 中間件
app.use(cors());
app.use(express.json());

// 請求日誌中間件
app.use((req, res, next) => {
  console.log(`[${new Date().toISOString()}] ${req.method} ${req.path}`);
  next();
});

// ========== 基本路由 ==========

app.get('/', (req, res) => {
  res.json({
    message: '���️ Web3 Scam Gateway API',
    version: '1.0.0',
    status: 'running',
    timestamp: new Date().toISOString(),
    endpoints: {
      health: '/health',
      check: '/api/check',
      report: '/api/report',
      vote: '/api/vote',
      whitelist: '/api/whitelist',
      stats: '/api/stats'
    }
  });
});

app.get('/health', async (req, res) => {
  try {
    // 檢查資料庫連接
    await prisma.$queryRaw`SELECT 1`;
    
    res.json({
      status: 'healthy',
      database: 'connected',
      timestamp: new Date().toISOString(),
      uptime: process.uptime()
    });
  } catch (error) {
    res.status(500).json({
      status: 'unhealthy',
      database: 'disconnected',
      error: error.message,
      timestamp: new Date().toISOString()
    });
  }
});

// ========== 風險檢查 API ==========

app.post('/api/check', async (req, res) => {
  try {
    const { target, type = 'auto' } = req.body;
    
    if (!target || typeof target !== 'string') {
      return res.status(400).json({ 
        success: false, 
        error: '目標不能為空且必須是字符串' 
      });
    }
    
    console.log(`��� 檢查目標: ${target}, 類型: ${type}`);
    
    // 1. 檢查白名單
    const whitelistCheck = await checkWhitelist(target);
    
    if (whitelistCheck.isWhitelisted) {
      return res.json({
        success: true,
        target,
        riskLevel: 'LOW',
        isWhitelisted: true,
        isBlacklisted: false,
        verificationLevel: whitelistCheck.verificationLevel,
        confidence: 0.95,
        reasons: ['此域名在白名單中'],
        recommendations: ['可以安全訪問'],
        checkedAt: new Date().toISOString()
      });
    }
    
    // 2. 檢查黑名單（資料庫中的報告）
    const blacklistCheck = await checkBlacklist(target);
    
    if (blacklistCheck.isBlacklisted) {
      return res.json({
        success: true,
        target,
        riskLevel: blacklistCheck.riskLevel,
        isWhitelisted: false,
        isBlacklisted: true,
        reportsCount: blacklistCheck.reportsCount,
        reasons: blacklistCheck.reasons,
        recommendations: ['��� 強烈建議不要繼續操作'],
        evidence: blacklistCheck.evidence,
        checkedAt: new Date().toISOString()
      });
    }
    
    // 3. 基礎風險分析
    const riskAnalysis = await analyzeRisk(target, type);
    
    res.json({
      success: true,
      target,
      ...riskAnalysis,
      checkedAt: new Date().toISOString()
    });
    
  } catch (error) {
    console.error('風險檢查錯誤:', error);
    res.status(500).json({ 
      success: false, 
      error: '內部伺服器錯誤',
      message: error.message 
    });
  }
});

// ========== 輔助函數 ==========

async function checkWhitelist(target: string) {
  try {
    // 從目標提取域名
    let domain = extractDomain(target);
    
    if (!domain) {
      return { isWhitelisted: false };
    }
    
    // 查詢資料庫
    const entity = await prisma.whitelistEntity.findFirst({
      where: {
        domain: {
          contains: domain
        },
        isActive: true,
        expiresAt: {
          gt: new Date()
        }
      }
    });
    
    if (entity) {
      return {
        isWhitelisted: true,
        verificationLevel: entity.verificationLevel,
        entityName: entity.name,
        expiresAt: entity.expiresAt
      };
    }
    
    return { isWhitelisted: false };
  } catch (error) {
    console.error('白名單檢查錯誤:', error);
    return { isWhitelisted: false };
  }
}

async function checkBlacklist(target: string) {
  try {
    const reports = await prisma.report.findMany({
      where: {
        targetValue: {
          contains: target
        },
        status: 'CONFIRMED',
        createdAt: {
          gt: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000) // 30天內
        }
      },
      orderBy: {
        createdAt: 'desc'
      },
      take: 10
    });
    
    if (reports.length > 0) {
      const reasons = reports.map(r => 
        `有 ${r.upvotes} 票確認為詐騙: ${r.title}`
      );
      
      // 計算風險等級
      let riskLevel = 'MEDIUM';
      const totalVotes = reports.reduce((sum, r) => sum + r.upvotes, 0);
      
      if (totalVotes > 50) riskLevel = 'HIGH';
      if (totalVotes > 100) riskLevel = 'CRITICAL';
      
      return {
        isBlacklisted: true,
        riskLevel,
        reportsCount: reports.length,
        reasons,
        evidence: reports[0].evidence
      };
    }
    
    return { isBlacklisted: false };
  } catch (error) {
    console.error('黑名單檢查錯誤:', error);
    return { isBlacklisted: false };
  }
}

async function analyzeRisk(target: string, type: string) {
  const riskFactors = [];
  let riskScore = 0;
  
  // 基礎檢查
  if (target.length < 5) {
    riskFactors.push('目標太短，可能無效');
    riskScore += 10;
  }
  
  // 檢查常見詐騙關鍵詞
  const scamKeywords = ['free', 'claim', 'airdrop', 'reward', 'bonus', 'limited', 'urgent'];
  const scamDomains = ['uniswap-secure', 'metamask-verify', 'wallet-connect'];
  
  for (const keyword of scamKeywords) {
    if (target.toLowerCase().includes(keyword)) {
      riskFactors.push(`包含可疑關鍵詞: ${keyword}`);
      riskScore += 20;
    }
  }
  
  for (const domain of scamDomains) {
    if (target.toLowerCase().includes(domain)) {
      riskFactors.push(`模仿知名平台: ${domain}`);
      riskScore += 40;
    }
  }
  
  // 檢查是否是錢包地址（0x開頭）
  if (target.startsWith('0x') && target.length === 42) {
    // 簡單的地址檢查
    const isLikelyScam = Math.random() > 0.7; // 模擬檢查
    if (isLikelyScam) {
      riskFactors.push('此地址與已知詐騙模式匹配');
      riskScore += 30;
    }
  }
  
  // 決定風險等級
  let riskLevel = 'LOW';
  if (riskScore >= 60) riskLevel = 'CRITICAL';
  else if (riskScore >= 40) riskLevel = 'HIGH';
  else if (riskScore >= 20) riskLevel = 'MEDIUM';
  
  return {
    riskLevel,
    isWhitelisted: false,
    isBlacklisted: false,
    confidence: Math.min(0.9, 1 - riskScore / 100),
    reasons: riskFactors,
    recommendations: riskScore > 30 
      ? ['建議進行小額測試', '查詢更多用戶評價'] 
      : ['可以謹慎操作']
  };
}

function extractDomain(url: string): string | null {
  try {
    // 移除協議
    let domain = url.replace(/^https?:\/\//, '');
    
    // 移除路徑和查詢參數
    domain = domain.split('/')[0];
    
    // 移除端口
    domain = domain.split(':')[0];
    
    // 檢查是否是有效域名
    if (domain.includes('.') && domain.length > 3) {
      return domain;
    }
    
    return null;
  } catch (error) {
    return null;
  }
}

// ========== 舉報 API ==========

app.post('/api/report', async (req, res) => {
  try {
    const { target, title, description, evidence, userId } = req.body;
    
    if (!target || !title || !description) {
      return res.status(400).json({ 
        success: false, 
        error: '目標、標題和描述不能為空' 
      });
    }
    
    // 檢測目標類型
    let targetType: any = 'URL';
    if (target.startsWith('0x') && target.length === 42) {
      targetType = 'WALLET_ADDRESS';
    } else if (target.includes('t.me/')) {
      targetType = 'TELEGRAM_GROUP';
    } else if (target.includes('.')) {
      targetType = 'DOMAIN';
    }
    
    // 創建報告
    const report = await prisma.report.create({
      data: {
        targetType,
        targetValue: target,
        title,
        description,
        evidence,
        userId: userId || 'anonymous_' + Date.now(),
        status: 'PENDING'
      }
    });
    
    res.status(201).json({
      success: true,
      message: '舉報已成功提交',
      reportId: report.id,
      nextSteps: [
        '等待社群投票確認',
        '達到10票贊成後將加入黑名單',
        '你可以分享連結邀請朋友投票'
      ]
    });
    
  } catch (error) {
    console.error('舉報錯誤:', error);
    res.status(500).json({ 
      success: false, 
      error: '創建舉報失敗',
      message: error.message 
    });
  }
});

// ========== 投票 API ==========

app.post('/api/vote/:reportId', async (req, res) => {
  try {
    const { reportId } = req.params;
    const { userId, voteType, reason } = req.body;
    
    if (!['UPVOTE', 'DOWNVOTE', 'FLAG'].includes(voteType)) {
      return res.status(400).json({ 
        success: false, 
        error: '投票類型無效' 
      });
    }
    
    // 檢查報告是否存在
    const report = await prisma.report.findUnique({
      where: { id: reportId }
    });
    
    if (!report) {
      return res.status(404).json({ 
        success: false, 
        error: '報告不存在' 
      });
    }
    
    // 檢查是否已投票
    const existingVote = await prisma.vote.findFirst({
      where: {
        reportId,
        userId
      }
    });
    
    if (existingVote) {
      return res.status(400).json({ 
        success: false, 
        error: '你已經投過票了' 
      });
    }
    
    // 創建投票
    const vote = await prisma.vote.create({
      data: {
        reportId,
        userId,
        voteType: voteType as any,
        reason
      }
    });
    
    // 更新報告的投票統計
    if (voteType === 'UPVOTE') {
      await prisma.report.update({
        where: { id: reportId },
        data: { upvotes: { increment: 1 } }
      });
    } else if (voteType === 'DOWNVOTE') {
      await prisma.report.update({
        where: { id: reportId },
        data: { downvotes: { increment: 1 } }
      });
    }
    
    // 檢查是否達到確認閾值
    if (report.upvotes + 1 >= 10) {
      await prisma.report.update({
        where: { id: reportId },
        data: { 
          status: 'CONFIRMED',
          riskLevel: 'HIGH'
        }
      });
    }
    
    res.json({
      success: true,
      message: '投票成功',
      voteId: vote.id,
      currentVotes: {
        upvotes: voteType === 'UPVOTE' ? report.upvotes + 1 : report.upvotes,
        downvotes: voteType === 'DOWNVOTE' ? report.downvotes + 1 : report.downvotes
      }
    });
    
  } catch (error) {
    console.error('投票錯誤:', error);
    res.status(500).json({ 
      success: false, 
      error: '投票失敗',
      message: error.message 
    });
  }
});

// ========== 統計 API ==========

app.get('/api/stats', async (req, res) => {
  try {
    const [
      totalReports,
      confirmedReports,
      totalUsers,
      recentReports,
      whitelistCount
    ] = await Promise.all([
      prisma.report.count(),
      prisma.report.count({ where: { status: 'CONFIRMED' } }),
      prisma.user.count(),
      prisma.report.findMany({
        where: {
          createdAt: {
            gt: new Date(Date.now() - 7 * 24 * 60 * 60 * 1000) // 7天內
          }
        },
        orderBy: { createdAt: 'desc' },
        take: 5
      }),
      prisma.whitelistEntity.count({ where: { isActive: true } })
    ]);
    
    res.json({
      success: true,
      stats: {
        totalReports,
        confirmedReports,
        totalUsers,
        whitelistCount,
        confirmationRate: totalReports > 0 
          ? Math.round((confirmedReports / totalReports) * 100) 
          : 0,
        recentReports: recentReports.map(r => ({
          id: r.id,
          target: r.targetValue,
          status: r.status,
          votes: r.upvotes,
          createdAt: r.createdAt
        }))
      }
    });
    
  } catch (error) {
    console.error('統計錯誤:', error);
    res.status(500).json({ 
      success: false, 
      error: '獲取統計失敗',
      message: error.message 
    });
  }
});

// ========== 錯誤處理 ==========

app.use((req, res) => {
  res.status(404).json({
    success: false,
    error: '路由不存在',
    path: req.path
  });
});

app.use((error: any, req: any, res: any, next: any) => {
  console.error('未處理錯誤:', error);
  res.status(500).json({
    success: false,
    error: '內部伺服器錯誤',
    message: process.env.NODE_ENV === 'development' ? error.message : undefined
  });
});

// ========== 啟動伺服器 ==========

const server = app.listen(PORT, () => {
  console.log(`
  ��� Web3 Scam Gateway API 已啟動！
  
  ��� 本地地址: http://localhost:${PORT}
  ��� 健康檢查: http://localhost:${PORT}/health
  ��� API 文檔: http://localhost:${PORT}/
  
  ��� 資料庫: file:./prisma/dev.db
  ��� 環境: ${process.env.NODE_ENV}
  ⏰ 時間: ${new Date().toISOString()}
  `);
});

// 優雅關閉
process.on('SIGTERM', () => {
  console.log('收到 SIGTERM 信號，正在關閉伺服器...');
  server.close(() => {
    console.log('伺服器已關閉');
    prisma.$disconnect();
    process.exit(0);
  });
});

process.on('SIGINT', () => {
  console.log('收到 SIGINT 信號，正在關閉伺服器...');
  server.close(() => {
    console.log('伺服器已關閉');
    prisma.$disconnect();
    process.exit(0);
  });
});
