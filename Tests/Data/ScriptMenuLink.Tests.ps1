. (Join-Path $PSScriptRoot '..\Support\TestBootstrap.ps1')

BeforeDiscovery {
  . (Resolve-DumplingsTestModulePath 'Tests\Support\Import-DataInfrastructure.ps1')
  Import-Module (Join-Path $Script:DumplingsModuleRoot 'Libraries\Data\HTML.psm1') -Force
}

Describe 'Get-ScriptMenuLink' -Tag Unit {
  BeforeAll {
    # The reader reports a menu as a table of entries, so a test states the entries it expects and
    # the check walks the fields of each one.
    function Compare-MenuLink {
      param ([object[]]$Links, [object[]]$Expected)

      $Links.Count | Should -Be $Expected.Count
      # A list of no entry states no field to walk, so the bound is the count itself.
      for ($Index = 0; $Index -lt $Expected.Count; $Index++) {
        $Expected[$Index].Keys | ForEach-Object {
          $Links[$Index].$_ | Should -BeExactly $Expected[$Index][$_]
        }
      }
    }
  }

  It 'reads the menu a script states (<Case>)' -ForEach @(
    @{
      # A bundle writes its menu as a literal whose strings are escaped, and an entry can carry a
      # component beside its address, which states braces of its own.
      Case       = 'with escaped labels and a component in a string'
      Parameters = @{ Content = 'var footerData={logo:"x",menus:[{label:"\u89E3\u51B3\u65B9\u6848",children:[{label:"\u5236\u9020",path:"/industry_solutions/manufacturing",target:"_self"},{label:"\u6C7D\u8F66",path:"/industry_solutions/automobile",target:"_self"}]},{label:"\u6CD5\u5F8B\u4E0E\u5408\u89C4",children:[{label:"\u670D\u52A1\u534F\u8BAE",path:"/terms",target:"_blank"}]}]};var other=1;' }
      Expected   = @(
        [ordered]@{ Group = '解决方案'; Label = '制造'; Path = '/industry_solutions/manufacturing' }
        [ordered]@{ Group = '解决方案'; Label = '汽车'; Path = '/industry_solutions/automobile' }
        [ordered]@{ Group = '法律与合规'; Label = '服务协议'; Path = '/terms' }
      )
    }
    @{
      Case       = 'stepping over a component stated beside an address'
      Parameters = @{ Content = 'var footerData={menus:[{label:"A",children:[{label:"B",path:"/b",target:"_self",suffix:import_react2.default.createElement(Tag,{mLevel:"M3",clickable:!1})}]}]}' }
      Expected   = @(
        [ordered]@{ Label = 'B'; Path = '/b' }
      )
    }
    @{
      Case       = 'not ending the object at a brace a string states'
      Parameters = @{ Content = 'var footerData={menus:[{label:"A",children:[{label:"Curl } and { brace",path:"/brace"}]}]}' }
      Expected   = @(
        [ordered]@{ Label = 'Curl } and { brace'; Path = '/brace' }
      )
    }
    @{
      # The entry that repeats an address already read is dropped, so the reader reaches only the
      # first and the third entry the script states.
      Case       = 'keeping a repeated address once, in the order the script states it'
      Parameters = @{ Content = 'var footerData={menus:[{label:"A",children:[{label:"One",path:"/x"},{label:"Two",path:"/x"},{label:"Three",path:"/y"}]}]}' }
      Expected   = @(
        [ordered]@{ Label = 'One'; Path = '/x' }
        [ordered]@{ Label = 'Three'; Path = '/y' }
      )
    }
    @{
      Case       = 'under the name the caller passes'
      Parameters = @{ Content = 'var navigationData={menus:[{label:"A",children:[{label:"B",path:"/b"}]}]}'; Variable = 'navigationData' }
      Expected   = @(
        [ordered]@{ Label = 'B'; Path = '/b' }
      )
    }
  ) {
    Compare-MenuLink -Links @(Get-ScriptMenuLink @Parameters) -Expected $Expected
  }

  It 'reads no entry from a script (<Case>)' -ForEach @(
    @{ Case = 'empty'; Content = '' }
    @{ Case = 'another variable only'; Content = 'var other={menus:[{label:"A",children:[{label:"B",path:"/b"}]}]}' }
    @{ Case = 'no menus key'; Content = 'var footerData={logo:"x"}' }
    @{ Case = 'unclosed object'; Content = 'var footerData={menus:[{label:"A",children:[{label:"B",path:"/b"}]}' }
    @{ Case = 'a children list that states no address'; Content = 'var footerData={menus:[{label:"A",children:[]}]}' }
  ) {
    Compare-MenuLink -Links @(Get-ScriptMenuLink -Content $Content) -Expected @()
  }
}

Describe 'Get-ScriptImportPath' -Tag Unit {
  It 'reads the chunks a bundle names beside it' {
    $Content = 'import{j as e}from"./vendor-react-EVMcHb2d.js";import"./page-404-hg_PwdNp.js";export const lazy=()=>import("../chunks/panel.js");'

    @(Get-ScriptImportPath -Content $Content) | Should -BeExactly @('./vendor-react-EVMcHb2d.js', './page-404-hg_PwdNp.js', '../chunks/panel.js')
  }

  It 'leaves out an address the script fetches from elsewhere' {
    $Content = 'import a from "react";import b from "https://cdn.example.test/lib.js";import c from "./local.js";'

    @(Get-ScriptImportPath -Content $Content) | Should -BeExactly @('./local.js')
  }

  It 'keeps a repeated chunk once, in the order the script names it' {
    @(Get-ScriptImportPath -Content 'import"./a.js";import"./b.js";import"./a.js"') | Should -BeExactly @('./a.js', './b.js')
  }

  It 'reads nothing from a script that names no chunk (<Case>)' -ForEach @(
    @{Case = 'empty'; Content = '' }
    @{Case = 'bare specifier'; Content = 'import a from "a.js";' }
  ) {
    @(Get-ScriptImportPath -Content $Content).Count | Should -Be 0
  }
}
