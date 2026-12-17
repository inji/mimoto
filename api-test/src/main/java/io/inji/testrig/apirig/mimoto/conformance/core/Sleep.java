package io.inji.testrig.apirig.mimoto.conformance.core;

/**
 * Utility for blocking the current thread for a fixed duration.
 */
public final class Sleep {
	private Sleep() {
	}

	/**
	 * Pauses the current thread for the given number of milliseconds.
	 *
	 * @param ms duration to sleep, in milliseconds
	 * @throws IllegalStateException if the thread is interrupted while sleeping
	 */
	public static void millis(long ms) {
		try {
			Thread.sleep(ms);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException("Interrupted", e);
		}
	}
}
