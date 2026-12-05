. (Join-Path $PSScriptRoot '..\Support\TestBootstrap.ps1')

BeforeDiscovery {
  . (Resolve-DumplingsTestModulePath 'Tests\Support\Import-DataInfrastructure.ps1')
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\Data\HTML.psm1') -Force
}

Describe 'Get-HtmlPageTagline' -Tag Unit {
  BeforeAll {
    # A build that states one product summary and sets its closing sentence as the headline.
    $Script:SummaryPage = @'
<html><head><meta name="description" content="飞书——先进企业协作与管理平台，提供协同办公套件。先进团队，先用飞书。" /></head>
<body><script>var d={"c":{"id":"a","property":{"type":"h1","content":"先进团队 先用飞书","isBold":true}}}</script></body></html>
'@
    # A build that states the headline as two explicit halves.
    $Script:HeroPage = @'
<html><head><meta name="description" content="飞书是真正的一站式企业沟通与协作系统。" /></head>
<body><script>window.d={"x":{"id":"x","tag":"FeishuHomeH1Title","style":{},"property":{"first":"在飞书 享高效","second":"飞书整合即时沟通、日历、视频会议等功能于一体。"}}}</script></body></html>
'@
  }

  It 'reports the sentence the summary closes with when the page sets it as a heading' {
    $Result = Get-HtmlPageTagline -Content $Script:SummaryPage -HeroLabel 'FeishuHomeH1Title'

    $Result.Tagline | Should -BeExactly '先进团队，先用飞书'
    $Result.Summary | Should -BeLike '飞书——先进企业协作与管理平台*'
    $Result.Subtitle | Should -BeNullOrEmpty
  }

  It 'reports the two halves of a headline component and the sentence under it' {
    $Result = Get-HtmlPageTagline -Content $Script:HeroPage -HeroLabel 'FeishuHomeH1Title'

    $Result.Tagline | Should -BeExactly '在飞书 享高效'
    $Result.Subtitle | Should -BeExactly '飞书整合即时沟通、日历、视频会议等功能于一体。'
  }

  It 'reads the heading the page states as a component script' {
    $Content = '<meta name="description" content="飞书——先进企业协作与管理平台。先进团队，先用飞书。"><script>react.createElement(C1,{content:"先进团队 先用飞书",tag:"h1"})</script>'

    (Get-HtmlPageTagline -Content $Content).Tagline | Should -BeExactly '先进团队，先用飞书'
  }

  It 'reads the heading the page states as markup' {
    $Content = '<meta property="og:description" content="飞书——先进企业协作与管理平台。先进团队，先用飞书。"><h1 class="title">先进团队 先用飞书</h1>'

    (Get-HtmlPageTagline -Content $Content).Tagline | Should -BeExactly '先进团队，先用飞书'
  }

  It 'reports no tagline when the closing sentence is not a heading' {
    $Content = '<meta name="description" content="飞书——先进企业协作与管理平台。加速企业成长。"><h1>别的标题</h1>'

    (Get-HtmlPageTagline -Content $Content).Tagline | Should -BeNullOrEmpty
  }

  It 'reports no tagline or summary from a page that states neither' {
    $Result = Get-HtmlPageTagline -Content '<html><body>nothing</body></html>'

    $Result.Tagline | Should -BeNullOrEmpty
    $Result.Summary | Should -BeNullOrEmpty
  }
}
