package scan

// DefaultKeywordRuleDef defines an initial Indonesian anti-judol / SEO spam / phishing rule.
type DefaultKeywordRuleDef struct {
	Keyword   string
	MatchType string
	Category  string
	Weight    int
}

// DefaultKeywordRules returns curated default rules weighted 1..100 to minimize false positives.
// All keywords are lowercase, trimmed, and use plain word/substring matching (no backtracking regexes).
func DefaultKeywordRules() []DefaultKeywordRuleDef {
	return []DefaultKeywordRuleDef{
		// Judol (high-confidence multi-word phrases)
		{Keyword: "situs judi online", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 95},
		{Keyword: "judi bola resmi", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 90},
		{Keyword: "bandar judi", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 85},
		{Keyword: "link alternatif judi", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 90},
		{Keyword: "daftar akun pro", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 80},
		{Keyword: "sbobet", MatchType: MatchWord, Category: KeywordCategoryJudol, Weight: 75},
		{Keyword: "casino online", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 85},
		{Keyword: "taruhan bola", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 80},
		{Keyword: "depo 10k", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 75},
		{Keyword: "deposit pulsa tanpa potongan", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 85},
		{Keyword: "bonus new member 100%", MatchType: MatchSubstring, Category: KeywordCategoryJudol, Weight: 80},

		// Slot
		{Keyword: "slot gacor", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 95},
		{Keyword: "rtp live slot", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 90},
		{Keyword: "link alternatif slot", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 90},
		{Keyword: "situs slot terpercaya", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 90},
		{Keyword: "gacor hari ini", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 75},
		{Keyword: "maxwin", MatchType: MatchWord, Category: KeywordCategorySlot, Weight: 65},
		{Keyword: "scatter hitam", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 70},
		{Keyword: "pragmatic play", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 55},
		{Keyword: "pg soft", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 50},
		{Keyword: "mahjong ways", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 55},
		{Keyword: "slot88", MatchType: MatchWord, Category: KeywordCategorySlot, Weight: 80},
		{Keyword: "zeus slot", MatchType: MatchSubstring, Category: KeywordCategorySlot, Weight: 75},

		// Togel
		{Keyword: "togel online", MatchType: MatchSubstring, Category: KeywordCategoryTogel, Weight: 90},
		{Keyword: "bandar togel", MatchType: MatchSubstring, Category: KeywordCategoryTogel, Weight: 90},
		{Keyword: "bocoran togel", MatchType: MatchSubstring, Category: KeywordCategoryTogel, Weight: 80},
		{Keyword: "toto gelap", MatchType: MatchSubstring, Category: KeywordCategoryTogel, Weight: 70},
		{Keyword: "prediksi sgp", MatchType: MatchSubstring, Category: KeywordCategoryTogel, Weight: 75},
		{Keyword: "data hk malam ini", MatchType: MatchSubstring, Category: KeywordCategoryTogel, Weight: 80},
		{Keyword: "keluaran macau", MatchType: MatchSubstring, Category: KeywordCategoryTogel, Weight: 80},
		{Keyword: "toto macau", MatchType: MatchSubstring, Category: KeywordCategoryTogel, Weight: 75},

		// SEO Spam
		{Keyword: "jasa backlink murah", MatchType: MatchSubstring, Category: KeywordCategorySpam, Weight: 55},
		{Keyword: "seo gambling", MatchType: MatchSubstring, Category: KeywordCategorySpam, Weight: 85},
		{Keyword: "agen resmi terpercaya", MatchType: MatchSubstring, Category: KeywordCategorySpam, Weight: 45},
		{Keyword: "situs resmi gampang menang", MatchType: MatchSubstring, Category: KeywordCategorySpam, Weight: 85},
		{Keyword: "obat kuat permanen", MatchType: MatchSubstring, Category: KeywordCategorySpam, Weight: 60},

		// Phishing
		{Keyword: "verifikasi akun anda segera", MatchType: MatchSubstring, Category: KeywordCategoryPhishing, Weight: 60},
		{Keyword: "rekening anda akan diblokir", MatchType: MatchSubstring, Category: KeywordCategoryPhishing, Weight: 75},
		{Keyword: "klaim hadiah anda sekarang", MatchType: MatchSubstring, Category: KeywordCategoryPhishing, Weight: 65},
		{Keyword: "konfirmasi pin atau otp", MatchType: MatchSubstring, Category: KeywordCategoryPhishing, Weight: 80},
	}
}
