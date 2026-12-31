import XCTest

final class ARTEXUITests: XCTestCase {
    @MainActor func testAppFollowsEnglishAndChineseLanguage() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--demo", "-AppleLanguages", "(en)"]
        app.launch()
        let create = app.buttons["create-task"]
        XCTAssertTrue(create.waitForExistence(timeout: 10))
        XCTAssertEqual(create.label, "Create Task")
        app.terminate()

        app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]
        app.launch()
        XCTAssertTrue(create.waitForExistence(timeout: 10))
        XCTAssertEqual(create.label, "创建任务")
    }
    @MainActor private func launchLive() throws -> XCUIApplication {
        guard ProcessInfo.processInfo.environment["ARTEX_RUN_LIVE_TESTS"] == "1" else {
            throw XCTSkip("Requires an explicitly configured device and test server")
        }
        #if targetEnvironment(simulator)
        throw XCTSkip("Live checks require a configured device")
        #else
        let app = XCUIApplication()
        app.launchArguments = ["--no-push", "-AppleLanguages", "(zh-Hans)"]
        app.launch()
        return app
        #endif
    }

    @MainActor func testLiveTaskOverviewReadOnly() throws {
        let app = try launchLive()
        let task = app.buttons.matching(NSPredicate(format: "identifier MATCHES %@", "task-[0-9]+")).firstMatch
        XCTAssertTrue(task.waitForExistence(timeout: 30))
        task.tap()
        let overview = app.buttons["open-task-overview"]
        XCTAssertTrue(overview.waitForExistence(timeout: 15))
        overview.tap()
        XCTAssertTrue(app.navigationBars["任务概览"].waitForExistence(timeout: 15))
    }

    @MainActor func testMissingFeaturesHideOptionalActions() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)", "--demo-no-features"]
        app.launch()
        XCTAssertTrue(app.buttons["task-52"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.tabBars.buttons["拦截"].exists)
        XCTAssertFalse(app.buttons["model-status"].exists)
        XCTAssertFalse(app.buttons["push-settings"].exists)
        app.buttons["task-52"].tap()
        XCTAssertTrue(app.segmentedControls.buttons["Sessions"].waitForExistence(timeout: 5))
        app.swipeUp()
        XCTAssertFalse(app.buttons["task-intercept-dashboard"].exists)
        XCTAssertFalse(app.buttons["task-model-status"].exists)
    }

    @MainActor func testDedicatedTaskOverviewAndDrillDown() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]
        app.launch()
        let task = app.buttons["task-52"]
        XCTAssertTrue(task.waitForExistence(timeout: 10))
        task.tap()
        let overview = app.buttons["open-task-overview"]
        XCTAssertTrue(overview.waitForExistence(timeout: 5))
        overview.tap()
        XCTAssertTrue(app.navigationBars["任务概览"].waitForExistence(timeout: 5))
        let finding = app.buttons["overview-finding-108"]
        XCTAssertTrue(finding.waitForExistence(timeout: 10))
        capture(app, name: "Dedicated task overview")
        finding.tap()
        XCTAssertTrue(app.buttons["finding-copy-all"].waitForExistence(timeout: 5))
        app.navigationBars.buttons.firstMatch.tap()
        let worker = app.buttons["overview-intent:38"]
        for _ in 0..<4 { if worker.isHittable { break }; app.swipeUp() }
        worker.tap()
        XCTAssertTrue(app.navigationBars["Session"].waitForExistence(timeout: 5))
        app.buttons["给主对话发 Hint"].tap()
        XCTAssertTrue(app.buttons["send-hint"].waitForExistence(timeout: 8))
    }

    @MainActor func testLongSessionSearchLoadsHistoryOnlyOnRequest() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        XCTAssertTrue(app.buttons["task-52"].waitForExistence(timeout: 10)); app.buttons["task-52"].tap()
        app.segmentedControls.buttons["Sessions"].tap()
        let search = app.textFields["搜索会话标题或 Worker ID"]
        XCTAssertTrue(search.waitForExistence(timeout: 10)); search.tap(); search.typeText("intent:1\n")
        XCTAssertFalse(app.buttons["intent:1"].exists)
        let all = app.buttons["search-all-sessions"]
        for _ in 0..<8 { if all.isHittable { break }; app.swipeUp() }
        XCTAssertTrue(all.isHittable); all.tap()
        XCTAssertTrue(app.staticTexts["共 42 个会话"].waitForExistence(timeout: 10))
        for _ in 0..<6 { if app.buttons["intent:1"].isHittable { break }; app.swipeUp() }
        XCTAssertTrue(app.buttons["intent:1"].waitForExistence(timeout: 10))
        capture(app, name: "Long session search requested explicitly")
    }

    @MainActor func testTaskPauseRequiresConfirmation() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        XCTAssertTrue(app.buttons["task-52"].waitForExistence(timeout: 10)); app.buttons["task-52"].tap()
        XCTAssertTrue(app.segmentedControls.buttons["概览"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["pause-task"].exists, "Pause must not be a tappable overview row")
        XCTAssertFalse(app.buttons["resume-task"].exists)
        app.buttons["task-actions"].tap(); app.buttons["pause-task"].tap()
        XCTAssertTrue(app.buttons["confirm-pause"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["resume-task"].exists, "Opening confirmation must not pause")
        capture(app, name: "Pause requires task confirmation")
        app.buttons["cancel-pause"].firstMatch.tap()
        XCTAssertFalse(app.buttons["resume-task"].exists, "Cancel must leave the task running")
        app.buttons["task-actions"].tap(); app.buttons["pause-task"].tap(); app.buttons["confirm-pause"].firstMatch.tap()
        XCTAssertTrue(app.buttons["resume-task"].waitForExistence(timeout: 10))
        app.buttons["resume-task"].tap()
        XCTAssertTrue(app.buttons["resume-task"].waitForNonExistence(timeout: 10))
        app.segmentedControls.buttons["Sessions"].tap()
        app.buttons["task-actions"].tap(); app.buttons["pause-task"].tap()
        XCTAssertTrue(app.buttons["confirm-pause"].waitForExistence(timeout: 5))
        app.buttons["cancel-pause"].firstMatch.tap()
        app.segmentedControls.buttons["概览"].tap()
        XCTAssertFalse(app.buttons["resume-task"].exists)
        capture(app, name: "Running overview without pause row")
    }

    @MainActor func testIncompleteInterceptHistoryDoesNotShowRate() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)", "--demo-intercepts", "--demo-intercept-legacy"]; app.launch(); app.tabBars.buttons["拦截"].tap()
        let rate = app.staticTexts["intercept-rate"]; XCTAssertTrue(rate.waitForExistence(timeout: 10)); XCTAssertEqual(rate.label, "—")
        XCTAssertTrue(app.staticTexts["intercept-incomplete-history"].exists)
        capture(app, name: "Incomplete history has no fabricated rate")
    }
    @MainActor func testInterceptDashboardAndDetails() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)", "--demo-intercepts"]; app.launch(); app.tabBars.buttons["拦截"].tap()
        let rate = app.staticTexts["intercept-rate"]; XCTAssertTrue(rate.waitForExistence(timeout: 10)); XCTAssertEqual(rate.label, "36.0%")
        capture(app, name: "Intercept dashboard overview")
        app.buttons["intercept-explanation"].tap(); XCTAssertTrue(app.staticTexts["超时与待审批"].waitForExistence(timeout: 5)); app.buttons["完成"].tap()
        app.segmentedControls.buttons["1 小时"].tap(); XCTAssertTrue(app.staticTexts["暂无审批记录"].waitForExistence(timeout: 10)); XCTAssertEqual(rate.label, "—")
        app.segmentedControls.buttons["24 小时"].tap()
        let affected = app.buttons["intercept-task-52"]
        for _ in 0..<5 { if affected.isHittable { break }; app.swipeUp() }
        XCTAssertTrue(affected.waitForExistence(timeout: 10)); affected.tap()
        XCTAssertTrue(app.staticTexts["Task #52 · 审批记录"].waitForExistence(timeout: 10))
        let record = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH %@", "intercept-record-")).firstMatch
        XCTAssertTrue(record.waitForExistence(timeout: 10)); record.tap()
        XCTAssertTrue(app.staticTexts["拦截与审批原因"].waitForExistence(timeout: 10)); capture(app, name: "Intercept approval reason")
        let task = app.buttons["intercept-open-task"]
        for _ in 0..<4 { if task.isHittable { break }; app.swipeUp() }
        task.tap(); XCTAssertTrue(app.segmentedControls.buttons["Sessions"].waitForExistence(timeout: 10))
        app.terminate(); app.launch(); app.tabBars.buttons["拦截"].tap()
        let records = app.buttons["intercept-records"]
        for _ in 0..<5 { if records.isHittable { break }; app.swipeUp() }
        records.tap(); XCTAssertTrue(app.staticTexts["36 条"].waitForExistence(timeout: 10))
        for _ in 0..<35 { if app.buttons["intercept-load-more"].isHittable { break }; app.swipeUp() }
        XCTAssertTrue(app.buttons["intercept-load-more"].isHittable); app.buttons["intercept-load-more"].tap()
        for _ in 0..<4 { if app.buttons["intercept-record-1001"].isHittable { break }; app.swipeUp() }
        XCTAssertTrue(app.buttons["intercept-record-1001"].waitForExistence(timeout: 10))
    }
    @MainActor func testLiveInterceptDashboardReadOnly() throws {
        let app = try launchLive()
        let tab = app.tabBars.buttons["拦截"]
        guard tab.waitForExistence(timeout: 15) else { throw XCTSkip("Source has no interception dashboard") }
        tab.tap()
        XCTAssertTrue(app.staticTexts["intercept-rate"].waitForExistence(timeout: 20))
    }

    @MainActor func testPushNotificationDestinations() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)", "--demo-push-task"]; app.launch()
        XCTAssertTrue(app.segmentedControls.buttons["Sessions"].waitForExistence(timeout: 15))
        capture(app, name: "Push opens matching task")
        app.terminate(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)", "--demo-push-finding"]; app.launch()
        XCTAssertTrue(app.staticTexts["订单接口缺少对象级访问校验"].waitForExistence(timeout: 15))
        capture(app, name: "Push opens matching finding")
    }
    @MainActor func testModelStatusAndTaskScope() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        let status = app.buttons["model-status"]; XCTAssertTrue(status.waitForExistence(timeout: 10)); status.tap()
        XCTAssertTrue(app.staticTexts["TTFT 中位数"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts["example-a"].firstMatch.waitForExistence(timeout: 10)); capture(app, name: "Model timing grouped by model")
        app.segmentedControls.buttons["24 小时"].tap(); app.buttons["指标说明"].tap()
        XCTAssertTrue(app.staticTexts["TTFT · 首 Token 时间"].waitForExistence(timeout: 5)); app.buttons["完成"].tap()
        XCTAssertTrue(app.segmentedControls.buttons["24 小时"].isSelected)
        for _ in 0..<4 { if app.buttons["model-call-9001"].isHittable { break }; app.swipeUp() }
        app.buttons["model-call-9001"].tap(); XCTAssertTrue(app.staticTexts["调用信息"].waitForExistence(timeout: 5)); capture(app, name: "Model call timing detail")
        app.navigationBars.buttons.firstMatch.tap()
        for _ in 0..<4 { if app.segmentedControls.buttons["24 小时"].isHittable { break }; app.swipeDown() }
        XCTAssertTrue(app.segmentedControls.buttons["24 小时"].isSelected)
        app.terminate(); app.launch(); app.buttons["task-52"].tap()
        for _ in 0..<5 { if app.buttons["task-model-status"].isHittable { break }; app.swipeUp() }
        app.buttons["task-model-status"].tap(); XCTAssertTrue(app.staticTexts["Task #52 · 模型状态"].waitForExistence(timeout: 10))
    }
    @MainActor func testLiveModelStatusReadOnly() throws {
        let app = try launchLive()
        let button = app.buttons["model-status"]
        guard button.waitForExistence(timeout: 20) else { throw XCTSkip("Source has no model telemetry") }
        button.tap()
        XCTAssertTrue(app.staticTexts["TTFT 中位数"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.staticTexts["每 10 秒更新"].waitForExistence(timeout: 20))
    }

    @MainActor func testAssetsBrowseSearchAndTaskLink() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        app.tabBars.buttons["Assets"].tap()
        let first = app.buttons["asset-1"]; XCTAssertTrue(first.waitForExistence(timeout: 10))
        capture(app, name: "Assets inventory")
        first.tap(); XCTAssertTrue(app.staticTexts["资产信息"].waitForExistence(timeout: 5))
        capture(app, name: "Asset detail")
        app.swipeUp(); let task = app.buttons["查看 Task #52"]
        for _ in 0..<4 { if task.isHittable { break }; app.swipeUp() }
        XCTAssertTrue(task.isHittable); task.tap(); XCTAssertTrue(app.segmentedControls.buttons["Sessions"].waitForExistence(timeout: 10))
        app.terminate(); app.launch(); app.tabBars.buttons["Assets"].tap()
        let search = app.textFields["搜索资产或输入 DSL"]; XCTAssertTrue(search.waitForExistence(timeout: 10))
        search.tap(); search.typeText("asset-62\n")
        XCTAssertTrue(app.buttons["asset-62"].waitForExistence(timeout: 10)); XCTAssertFalse(app.buttons["asset-1"].exists)
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5))
    }
    @MainActor func testProgressiveLiveOutput() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)", "--demo-stream"]; app.launch()
        XCTAssertTrue(app.buttons["task-52"].waitForExistence(timeout: 10)); app.buttons["task-52"].tap()
        app.segmentedControls.buttons["Sessions"].tap(); app.buttons["main-chat"].tap()
        let live = app.staticTexts["live-output"]; XCTAssertTrue(live.waitForExistence(timeout: 10))
        let initial = live.label; XCTAssertLessThan(initial.count, 90)
        XCTAssertTrue(live.isHittable); capture(app, name: "Live output in progress")
        let grew = NSPredicate { _, _ in live.exists && live.label.count > initial.count + 8 }
        expectation(for: grew, evaluatedWith: nil); waitForExpectations(timeout: 5)
        XCTAssertTrue(app.descendants(matching: .any)["activity-record-104"].waitForExistence(timeout: 12))
        XCTAssertTrue(app.staticTexts["正在输出"].waitForNonExistence(timeout: 5))
        capture(app, name: "Live output completed")
    }
    @MainActor func testLiveAssetsReadOnly() throws {
        let app = try launchLive()
        let tab = app.tabBars.buttons["Assets"]
        XCTAssertTrue(tab.waitForExistence(timeout: 10))
        tab.tap()
        let asset = app.buttons.matching(NSPredicate(format: "identifier MATCHES %@", "asset-[0-9]+")).firstMatch
        XCTAssertTrue(asset.waitForExistence(timeout: 30))
        asset.tap()
        XCTAssertTrue(app.staticTexts["资产信息"].waitForExistence(timeout: 10))
    }

    @MainActor func testLiveSessionReadOnly() throws {
        let app = try launchLive()
        let task = app.buttons.matching(NSPredicate(format: "identifier MATCHES %@", "task-[0-9]+")).firstMatch
        XCTAssertTrue(task.waitForExistence(timeout: 30)); task.tap()
        app.segmentedControls.buttons["Sessions"].tap()
        let worker = app.buttons.matching(NSPredicate(format: "identifier BEGINSWITH %@", "intent:")).firstMatch
        XCTAssertTrue(worker.waitForExistence(timeout: 30)); worker.tap()
        let record = app.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH %@", "activity-record-")).firstMatch
        XCTAssertTrue(record.waitForExistence(timeout: 30))
        XCTAssertTrue(app.progressIndicators["session-loading"].waitForNonExistence(timeout: 5))
        XCUIDevice.shared.press(.home); app.activate()
        XCTAssertTrue(record.waitForExistence(timeout: 15))
        XCTAssertTrue(app.progressIndicators["session-loading"].waitForNonExistence(timeout: 10))
    }
    @MainActor func testSlowSessionLoadAndForegroundRecovery() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)", "--slow-session"]; app.launch()
        XCTAssertTrue(app.buttons["task-52"].waitForExistence(timeout: 10)); app.buttons["task-52"].tap()
        app.segmentedControls.buttons["Sessions"].tap()
        let worker = app.buttons["intent:38"]; XCTAssertTrue(worker.waitForExistence(timeout: 10)); worker.tap()
        let record = app.descendants(matching: .any).matching(NSPredicate(format: "identifier BEGINSWITH %@", "activity-record-")).firstMatch
        XCTAssertTrue(record.waitForExistence(timeout: 10)); XCTAssertFalse(app.progressIndicators["session-loading"].exists)
        XCUIDevice.shared.press(.home); app.activate()
        XCTAssertTrue(record.waitForExistence(timeout: 10)); XCTAssertTrue(app.progressIndicators["session-loading"].waitForNonExistence(timeout: 10))
        app.navigationBars.buttons.firstMatch.tap(); worker.tap()
        XCTAssertTrue(record.waitForExistence(timeout: 10))
        app.buttons["给主对话发 Hint"].tap()
        XCTAssertTrue(app.textFields["chat-input"].waitForExistence(timeout: 10) || app.textViews["chat-input"].exists)
        XCTAssertTrue(record.waitForExistence(timeout: 10))
    }
    @MainActor func testSearchKeyboardDismissal() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        XCTAssertTrue(app.buttons["task-52"].waitForExistence(timeout: 10))
        checkSearchKeyboard(app, placeholder: "搜索任务名称或 ID", screenshot: "Tasks search keyboard")
        app.textFields["搜索任务名称或 ID"].tap(); app.buttons["archive-list"].tap()
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5))
        checkSearchKeyboard(app, placeholder: "搜索归档名称或 Task ID", screenshot: "Archives search keyboard")
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(app.buttons["task-52"].exists)
    }
    @MainActor func testSessionsAndFindingsKeyboardDismissal() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        XCTAssertTrue(app.buttons["task-52"].waitForExistence(timeout: 10))
        app.buttons["task-52"].tap(); app.segmentedControls.buttons["Sessions"].tap()
        checkSearchKeyboard(app, placeholder: "搜索会话标题或 Worker ID", screenshot: "Sessions search keyboard")
        app.buttons["main-chat"].tap()
        XCTAssertTrue(app.buttons["send-hint"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.keyboards.firstMatch.exists)
        app.terminate(); app.launch()
        app.tabBars.buttons["Findings"].tap()
        checkSearchKeyboard(app, placeholder: "搜索发现、资产或关键词", screenshot: "Findings search keyboard")
        app.textFields["搜索发现、资产或关键词"].tap(); app.buttons["finding-108"].tap()
        XCTAssertTrue(app.staticTexts["报告"].waitForExistence(timeout: 10))
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5))
    }
    @MainActor private func checkSearchKeyboard(_ app: XCUIApplication, placeholder: String, screenshot: String) {
        let field = app.textFields[placeholder].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 10)); field.tap(); field.typeText("zzzz")
        XCTAssertTrue(app.keyboards.firstMatch.waitForExistence(timeout: 5)); capture(app, name: screenshot)
        // The keyboard's accessibility frame excludes its candidate bar. Stay
        // inside the list, including when the filtered result contains no rows.
        let y = app.keyboards.firstMatch.frame.minY - 100
        app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: 7, dy: y)).tap()
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5), "Empty-space tap must dismiss the keyboard")
        XCTAssertEqual(field.value as? String, "zzzz")
        capture(app, name: screenshot + " dismissed")
        field.tap(); XCTAssertTrue(app.keyboards.firstMatch.waitForExistence(timeout: 5))
        let start = app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: 7, dy: field.frame.maxY + 20))
        let end = app.coordinate(withNormalizedOffset: .zero).withOffset(CGVector(dx: 7, dy: app.keyboards.firstMatch.frame.minY - 12))
        start.press(forDuration: 0.05, thenDragTo: end)
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5), "Dragging an empty list must dismiss the keyboard")
        XCTAssertEqual(field.value as? String, "zzzz")
        field.tap(); field.typeText("\n")
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5), "Search key must dismiss the keyboard")
        XCTAssertEqual(field.value as? String, "zzzz")
        field.tap(); app.buttons["清除"].firstMatch.tap()
        XCTAssertTrue(app.keyboards.firstMatch.exists, "Clearing a query should keep the field editable")
        field.typeText("again"); XCTAssertEqual(field.value as? String, "again")
        app.buttons["清除"].firstMatch.tap()
        field.typeText("\n")
        XCTAssertTrue(app.keyboards.firstMatch.waitForNonExistence(timeout: 5))
    }
    @MainActor func testTaskSessionAndHintFlow() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        XCTAssertTrue(app.buttons["task-52"].waitForExistence(timeout: 15))
        capture(app, name: "Tasks compact")
        app.buttons["task-52"].tap()
        capture(app, name: "Task overview")
        app.segmentedControls.buttons["Sessions"].tap()
        XCTAssertTrue(app.buttons["main-chat"].waitForExistence(timeout: 10))
        capture(app, name: "Sessions compact")
        app.buttons["main-chat"].tap()
        let input = app.textViews["chat-input"].exists ? app.textViews["chat-input"] : app.textFields["chat-input"]
        XCTAssertTrue(input.waitForExistence(timeout: 10))
        capture(app, name: "Main conversation")
        input.tap(); input.typeText("Please summarize progress")
        capture(app, name: "Chat keyboard")
        app.buttons["send-hint"].tap()
        XCTAssertTrue(app.staticTexts["已收到服务器回复"].waitForExistence(timeout: 10))
        capture(app, name: "Main chat")
    }
    @MainActor private func capture(_ app: XCUIApplication, name: String) {
        guard app.launchArguments.contains("--demo") else { return }
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.name = name
        attachment.lifetime = .deleteOnSuccess
        add(attachment)
    }
    @MainActor func testArchiveListAndRoundTrip() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        XCTAssertTrue(app.buttons["archive-list"].waitForExistence(timeout: 10)); app.buttons["archive-list"].tap()
        XCTAssertTrue(app.buttons["archive-31"].waitForExistence(timeout: 10)); capture(app, name: "Archive list")
        app.navigationBars.buttons.firstMatch.tap()
        app.buttons["task-47"].tap(); app.buttons["task-actions"].tap(); app.buttons["archive-task"].tap()
        app.buttons["confirm-archive"].firstMatch.tap()
        let restore = app.buttons["restore-archive"]
        XCTAssertTrue(restore.waitForExistence(timeout: 15)); capture(app, name: "Archive ready")
        restore.tap(); app.buttons["confirm-restore"].firstMatch.tap()
        XCTAssertTrue(app.buttons["open-restored-task"].waitForExistence(timeout: 15)); capture(app, name: "Archive restored")
        app.buttons["open-restored-task"].tap()
        XCTAssertTrue(app.staticTexts["文件服务安全基线"].waitForExistence(timeout: 10))
        XCTAssertFalse(app.buttons["继续任务"].exists)
    }
    @MainActor func testSubmittingCopyPreservesSeparateNewTaskDraft() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--demo", "-AppleLanguages", "(en)"]
        app.launch()
        let create = app.buttons["create-task"]
        XCTAssertTrue(create.waitForExistence(timeout: 10))
        create.tap()
        let name = app.textFields["task-name"]
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.tap()
        name.typeText("Unsent draft")
        app.buttons["save-draft"].tap()

        let original = app.buttons["task-52"]
        XCTAssertTrue(original.waitForExistence(timeout: 5))
        original.tap()
        app.buttons["task-actions"].tap()
        app.buttons["copy-task"].tap()
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        XCTAssertNotEqual(name.value as? String, "Unsent draft")
        app.buttons["submit-task"].tap()
        XCTAssertTrue(app.staticTexts["ARTEX Demo · Task #53"].waitForExistence(timeout: 10))
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(app.staticTexts["ARTEX Demo · Task #52"].waitForExistence(timeout: 5))
        app.navigationBars.buttons.firstMatch.tap()
        XCTAssertTrue(create.waitForExistence(timeout: 5))
        create.tap()
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        XCTAssertEqual(name.value as? String, "Unsent draft")
    }

    @MainActor func testEditsDuringCreationRemainInNextDraft() throws {
        let app = XCUIApplication()
        app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)", "--hold-create"]
        app.launch()
        let create = app.buttons["create-task"]
        XCTAssertTrue(create.waitForExistence(timeout: 10))
        create.tap()
        let name = app.textFields["task-name"]
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        name.tap()
        name.typeText("Example")
        let goal = app.textViews["task-goal"].exists ? app.textViews["task-goal"] : app.textFields["task-goal"]
        goal.tap()
        goal.typeText("Example goal")
        app.buttons["submit-task"].tap()
        let release = app.buttons["release-create"]
        XCTAssertTrue(release.waitForExistence(timeout: 5))
        name.tap()
        name.typeText(" draft")
        XCTAssertEqual(name.value as? String, "Example draft")
        release.tap()
        XCTAssertTrue(app.segmentedControls.buttons["Sessions"].waitForExistence(timeout: 10))
        app.navigationBars.buttons.firstMatch.tap()
        create.tap()
        XCTAssertTrue(name.waitForExistence(timeout: 5))
        XCTAssertEqual(name.value as? String, "Example draft")
    }

    @MainActor func testFindingsAndCreation() throws {
        let app = XCUIApplication(); app.launchArguments = ["--demo", "-AppleLanguages", "(zh-Hans)"]; app.launch()
        XCTAssertTrue(app.tabBars.buttons["Findings"].waitForExistence(timeout: 10)); app.tabBars.buttons["Findings"].tap()
        XCTAssertTrue(app.buttons["finding-108"].waitForExistence(timeout: 10)); capture(app, name: "Findings compact")
        app.buttons["finding-108"].tap(); XCTAssertTrue(app.staticTexts["报告"].waitForExistence(timeout: 10)); capture(app, name: "Finding report")
        let summary = app.textViews.matching(NSPredicate(format: "value == %@", "测试环境的订单接口未验证资源与当前用户的归属关系。")).firstMatch
        XCTAssertTrue(summary.waitForExistence(timeout: 5)); summary.press(forDuration: 1.2)
        let editCopy = app.menuItems.matching(NSPredicate(format: "label IN %@", ["Copy", "复制", "拷贝"])).firstMatch
        XCTAssertTrue(editCopy.waitForExistence(timeout: 5)); capture(app, name: "Finding native text selection"); editCopy.tap()
        app.buttons["finding-copy-summary"].tap()
        XCTAssertEqual(app.buttons["finding-copy-summary"].label, "已复制摘要")
        app.terminate(); app.launch(); app.buttons["create-task"].tap()
        let summaryGoal = app.textViews["task-goal"].exists ? app.textViews["task-goal"] : app.textFields["task-goal"]
        XCTAssertTrue(summaryGoal.waitForExistence(timeout: 10)); summaryGoal.tap(); summaryGoal.press(forDuration: 1.2)
        app.menuItems.matching(NSPredicate(format: "label IN %@", ["Paste", "粘贴"])).firstMatch.tap()
        XCTAssertEqual(summaryGoal.value as? String, "测试环境的订单接口未验证资源与当前用户的归属关系。")
        app.terminate(); app.launch(); app.tabBars.buttons["Findings"].tap(); app.buttons["finding-108"].tap()
        app.buttons["finding-copy-all"].tap()
        app.terminate(); app.launch()
        app.buttons["create-task"].tap()
        let name = app.textFields["task-name"]; XCTAssertTrue(name.waitForExistence(timeout: 10)); name.tap(); name.typeText("Demo mobile task")
        let goal = app.textViews["task-goal"].exists ? app.textViews["task-goal"] : app.textFields["task-goal"]; goal.tap(); goal.press(forDuration: 1.2)
        app.menuItems.matching(NSPredicate(format: "label IN %@", ["Paste", "粘贴"])).firstMatch.tap()
        let pasted = goal.value as? String ?? ""
        XCTAssertTrue(pasted.contains("# 订单接口缺少对象级访问校验"))
        XCTAssertTrue(pasted.contains("## 证据\n\n已保存两组测试身份的响应对照。"))
        XCTAssertTrue(pasted.contains("## 修复建议\n在服务端统一验证资源归属，并加入回归检查。"))
        app.buttons["submit-task"].tap()
        XCTAssertTrue(app.staticTexts["Demo mobile task"].waitForExistence(timeout: 10))
    }
}
