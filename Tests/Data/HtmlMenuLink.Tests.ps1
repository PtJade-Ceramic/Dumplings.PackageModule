. (Join-Path $PSScriptRoot '..\Support\TestBootstrap.ps1')

BeforeDiscovery {
  . (Resolve-DumplingsTestModulePath 'Tests\Support\Import-DataInfrastructure.ps1')
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\Data\HTML.psm1') -Force
}

Describe 'Get-HtmlMenuLink' -Tag Unit {
  It 'reads the pairs a page states (<Case>)' -ForEach @(
    @{Case = 'as JSON'; Content = '<script>var d={"menu":[{"label":"功能概览","path":"/product/overview"},{"label":"客户案例","path":"/customers"}]}</script>'; Labels = @('功能概览', '客户案例'); Paths = @('/product/overview', '/customers') }
    @{Case = 'as escaped JSON'; Content = '<script>window.d={"data":"{\"menus\":[{\"label\":\"功能概览\",\"path\":\"/product/overview\"}]}"}</script>'; Labels = @('功能概览'); Paths = @('/product/overview') }
    @{Case = 'as escaped JSON separated with an escaped newline'; Content = '{\"label\": \"媒体\",\n            \"path\": \"/solutions/media\",\n            \"target\": \"_self\"}'; Labels = @('媒体'); Paths = @('/solutions/media') }
  ) {
    $Links = @(Get-HtmlMenuLink -Content $Content)

    $Links.Count | Should -Be $Labels.Count
    @($Links.Label) | Should -BeExactly $Labels
    @($Links.Path) | Should -BeExactly $Paths
  }

  It 'reads pairs keyed by link as well as by path' {
    $Content = '{"label":"Docs","link":"https://example.test/docs"}'
    (Get-HtmlMenuLink -Content $Content)[0].Path | Should -BeExactly 'https://example.test/docs'
    @(Get-HtmlMenuLink -Content $Content -PathKey 'path').Count | Should -Be 0
  }

  It 'starts at the anchor so a later menu wins over an earlier one' {
    (Get-HtmlMenuLink -Content '{"label":"新媒体","path":"/solutions/media"}<footer id="footer" data-name="copyrights">{"label":"媒体","path":"/solutions/media"}' -Anchor 'copyrights')[0].Label | Should -BeExactly '媒体'
  }

  It 'keeps a repeated address once, in the order the page states it' {
    $Links = @(Get-HtmlMenuLink -Content '{"label":"A","path":"/x"},{"label":"B","path":"/x"},{"label":"C","path":"/y"}')

    $Links.Count | Should -Be 2
    $Links[0].Label | Should -BeExactly 'A'
    $Links[1].Path | Should -BeExactly '/y'
  }

  It 'reads nothing from a page that states no menu' {
    @(Get-HtmlMenuLink -Content '<html><body>no menu here</body></html>').Count | Should -Be 0
    @(Get-HtmlMenuLink -Content '').Count | Should -Be 0
  }

  It 'unescapes a label the page escaped' {
    (Get-HtmlMenuLink -Content '{"label":"A\u0026B","path":"/ab"}')[0].Label | Should -BeExactly 'A&B'
  }
}
