package io.mosip.mimoto.service.device;

import io.mosip.mimoto.config.device.DeviceIntegrityProperties;
import io.mosip.mimoto.repository.DeviceRegistrationRepository;
import org.junit.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.config.CronTask;
import org.springframework.scheduling.config.ScheduledTaskHolder;
import org.springframework.scheduling.support.ScheduledMethodRunnable;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Starts a context with scheduling on, as MimotoServiceApplication does, to show the scheduler calls the cleanup.
 */
public class DeviceRegistrationCleanupScheduleTest {

    @Configuration
    @EnableScheduling
    @EnableConfigurationProperties(DeviceIntegrityProperties.class)
    static class SchedulingOn {
    }

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(SchedulingOn.class)
            .withBean(DeviceRegistrationRepository.class, () -> mock(DeviceRegistrationRepository.class))
            .withBean(DeviceRegistrationCleanup.class);

    private static List<String> cleanupCronExpressions(ScheduledTaskHolder scheduler) {
        return scheduler.getScheduledTasks().stream()
                .filter(task -> task.getTask() instanceof CronTask)
                .map(task -> (CronTask) task.getTask())
                .filter(task -> task.getRunnable() instanceof ScheduledMethodRunnable runnable
                        && runnable.getMethod().getName().equals("removeUnusedRegistrations"))
                .map(CronTask::getExpression)
                .toList();
    }

    @Test
    public void should_scheduleTheCleanupDailyAt0330_when_noCronIsConfigured() {
        runner.run(context -> assertThat(cleanupCronExpressions(context.getBean(ScheduledTaskHolder.class)))
                .containsExactly("0 30 3 * * *"));
    }

    @Test
    public void should_scheduleTheCleanupWithTheConfiguredCron_when_oneIsSet() {
        runner.withPropertyValues("wallet.device-integrity.cleanup.cron=0 0 4 * * *")
                .run(context -> assertThat(cleanupCronExpressions(context.getBean(ScheduledTaskHolder.class)))
                        .containsExactly("0 0 4 * * *"));
    }
}
